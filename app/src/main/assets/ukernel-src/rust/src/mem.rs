// SPDX-License-Identifier: GPL-3.0-or-later
//! Rust 内存计算管理 phase1 (岡田 2027-01-01「Rust内存计算 管理」)。
//!
//! 现状核查: 本 crate 此前只有解析/编码/JSON 缓冲等模块, 内存面靠
//! Vec/String 与 extern "C" realloc/free (jnicap/jnijson), 没有统一的
//! 布局计算、分配账、所有权/借用校验与泄漏检测。本模块补这一层:
//!
//! - 布局计算: size/align/offset/padding, 全部 checked 算术, 对齐须
//!   2 的幂 (与 std::alloc::Layout 口径一致, 只借架构不抄实现)。
//! - 动态预算: 最小提交 256MiB、按需倍增、上限 1GiB (与解释器内存
//!   口径一致: 动态分配, 不是固定预占; 本模块只记账不预分配)。
//! - 分配账: 代际句柄 (id+generation), 双重释放 / use-after-free /
//!   过期句柄分别具名报错, 泄漏报告列活分配。
//! - 所有权/借用/生命周期: owner token 移动后旧 token 失效; 共享借用
//!   与可变借用互斥 (多读或一写); 作用域结束使该作用域借用失效,
//!   借用未结束时 drop owner 报错不入账。
//! - 引用计数/弱引用: strong 归零即释放字节账, weak upgrade 在
//!   strong=0 时失败; 强引用未归零的活对象进泄漏报告。
//! - SELinux 只放行: 检查恒 granted, would-deny 只记 finding 计数,
//!   不做拒绝 (岡田定版)。
//! - 写/读/删保留: 分配持有真实字节缓冲, write/read/delete 全保留,
//!   delete 清零后释放。
//!
//! 边界: 本模块是 Rust 侧记账与校验层, 尚未接入 guest syscall /
//! 解释器热路径, 不冒充已消费; 真机未验证。
//!
//! phase2 (岡田「再加内存计算, 使用 管理 归还」): 使用/归还面——
//! checkout 独占借出与 return_checkout 归还 (双重归还/未借出使用
//! 具名)、realloc 增长/缩容账、reborrow 重借用 (父借用挂起)、
//! Pin 登记 (钉住后增长搬移具名拒)、Send/Sync 标记校验、强引用
//! 边与 Rc 环报告、arena 批量归还、size class 与碎片率报告。
//!
//! phase3: cbindgen 白名单+生成头+C 探针链接对拍 (三导出);
//! free-list 分级分配器本体 (size class 槽复用/分裂/合并、外部
//! 碎片率、延迟归还队列); 两阶段借用 (预留期共享可读、激活转
//! 独占)、借用冲突诊断定位、作用域借出自动归还。
//!
//! phase5: memsz 单账 C ABI 导出 (提交档/对账纯计算入 cbindgen
//! 白名单 + C 探针对拍) 与冲突明细打包回报; ManagedRegion arena
//! 批量归还同步偏移账 + 压力分级排空 (限量/碎片联动); 预留
//! 抢占与公平等待队列 (老化防饿死、晋升激活序)。
//!
//! phase6: memsz 需求/观测对账与冲突解包 C 消费面 (新导出入
//! cbindgen 白名单); 分级排空阈值调参面 (默认与 phase5 一致);
//! 预留/等待者统一 tick 回收与抢占后被抢占者自动入队; arena
//! 成员 realloc 双账联动与借用/借出面。
//!
//! phase7: memsz 观测采样账与漂移告警分级 C 消费面、分级等级
//! 纯计算与压力调参建议账; 等待队列上限背压/公平性长跑账/
//! 抢占链序; arena 成员 defer/压力联动与 realloc 原地增长。
//!
//! phase4: memsz 增长面同源单账 (DynamicBudget 与 guest 提交档
//! 一账对账、漂移点名); FreeList 与 MemManager 合一 (句柄+偏移
//! 双账、延迟归还联动、压力自动排空); 借用深化 (冲突诊断定位
//! 到 token/作用域深度、预留优先级/超时回收、reborrow 与预留
//! 交叉语义钉版)。

use std::collections::{BTreeMap, BTreeSet};

/// 最小提交: 256MiB (动态增长起点, 非固定预占)。
pub const MIN_COMMIT: u64 = 268_435_456;
/// 上限: 1GiB。
pub const MAX_COMMIT: u64 = 1_073_741_824;
/// 单次分配对齐上限 (页对齐面)。
pub const MAX_ALIGN: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemError {
    BadAlign,
    Overflow,
    OverCap,
    DoubleFree,
    UseAfterFree,
    StaleHandle,
    UnknownHandle,
    BorrowConflict,
    BorrowOutlivesOwner,
    StaleOwner,
    StaleBorrow,
    WeakDead,
    OutOfBounds,
    RefUnderflow,
    // phase2
    DoubleReturn,
    NotCheckedOut,
    Pinned,
    NotSend,
    NotSync,
    ArenaUnknown,
    NoSuchEdge,
    // phase3
    BadFree,
    DeferredPending,
    // phase6
    BadThreshold,
    // phase7
    QueueFull,
}

pub type MemResult<T> = Result<T, MemError>;

/// 对齐向上取整 (checked)。align 须为 2 的幂且 1..=MAX_ALIGN。
pub fn align_up(size: u64, align: u64) -> MemResult<u64> {
    if align == 0 || align > MAX_ALIGN || !align.is_power_of_two() {
        return Err(MemError::BadAlign);
    }
    let mask = align - 1;
    size.checked_add(mask)
        .map(|v| v & !mask)
        .ok_or(MemError::Overflow)
}

/// 单个布局: size/align 与填充后占用。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutSpec {
    pub size: u64,
    pub align: u64,
    pub padded: u64,
}

pub fn layout(size: u64, align: u64) -> MemResult<LayoutSpec> {
    // 与 std Layout 同口径: size 不得超过 isize::MAX 量级。
    if size > (isize::MAX as u64) {
        return Err(MemError::Overflow);
    }
    Ok(LayoutSpec { size, align, padded: align_up(size, align)? })
}

/// 数组布局: stride = elem 填充后大小, 总量 checked。
pub fn array_layout(elem_size: u64, elem_align: u64, count: u64) -> MemResult<LayoutSpec> {
    let elem = layout(elem_size, elem_align)?;
    let total = elem.padded.checked_mul(count).ok_or(MemError::Overflow)?;
    layout(total, elem_align)
}

/// 结构体布局 (repr(C) 顺序): 返回 (每字段 offset, 总布局, padding 总量)。
pub fn struct_layout(fields: &[(u64, u64)]) -> MemResult<(Vec<u64>, LayoutSpec, u64)> {
    let mut offsets = Vec::with_capacity(fields.len());
    let mut cur: u64 = 0;
    let mut max_align: u64 = 1;
    let mut padding: u64 = 0;
    for &(size, align) in fields {
        let _ = layout(size, align)?; // 校验对齐与溢出面
        let off = align_up(cur, align)?;
        padding += off - cur;
        offsets.push(off);
        cur = off.checked_add(size).ok_or(MemError::Overflow)?;
        if align > max_align {
            max_align = align;
        }
    }
    let total = layout(cur, max_align)?;
    padding += total.padded - cur;
    Ok((offsets, total, padding))
}

/// 动态预算: committed 从 MIN_COMMIT 起按需倍增至 MAX_COMMIT。
/// 只记账, 不预分配真实内存。
#[derive(Debug, Clone)]
pub struct DynamicBudget {
    pub committed: u64,
    pub used: u64,
    pub peak_used: u64,
    pub grows: u64,
}

impl Default for DynamicBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicBudget {
    pub fn new() -> Self {
        DynamicBudget { committed: MIN_COMMIT, used: 0, peak_used: 0, grows: 0 }
    }

    /// 为 need 字节扩容: 倍增 committed 直到装下 used+need 或触上限。
    /// 超上限回 OverCap 且不改状态。
    pub fn ensure(&mut self, need: u64) -> MemResult<()> {
        let want = self.used.checked_add(need).ok_or(MemError::Overflow)?;
        if want > MAX_COMMIT {
            return Err(MemError::OverCap);
        }
        let mut c = self.committed;
        let mut grows = 0u64;
        while c < want {
            c = (c * 2).min(MAX_COMMIT);
            grows += 1;
        }
        self.committed = c;
        self.grows += grows;
        Ok(())
    }

    pub fn charge(&mut self, bytes: u64) -> MemResult<()> {
        self.ensure(bytes)?;
        self.used += bytes;
        if self.used > self.peak_used {
            self.peak_used = self.used;
        }
        Ok(())
    }

    pub fn discharge(&mut self, bytes: u64) {
        self.used = self.used.saturating_sub(bytes);
    }

    pub fn headroom(&self) -> u64 {
        MAX_COMMIT - self.used
    }
}

/// 代际句柄: 槽位复用后旧句柄 generation 不符 -> StaleHandle。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Handle {
    pub id: u32,
    pub generation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Delete,
}

struct Alloc {
    generation: u32,
    live: bool,
    spec: LayoutSpec,
    data: Vec<u8>,
    owner_epoch: u32,
    shared_borrows: u32,
    mut_borrow: bool,
    strong: u32,
    weak: u32,
    born_seq: u64,
}

struct BorrowRec {
    h: Handle,
    depth: u32,
    is_mut: bool,
    /// phase2 reborrow: 父借用 token; 父在子存活期挂起。
    parent: Option<u64>,
    suspended: bool,
    children: u32,
}

/// 分配账 + 所有权/借用/引用计数 + SELinux 只放行 finding 账。
pub struct MemManager {
    pub budget: DynamicBudget,
    slots: Vec<Option<Alloc>>,
    free_slots: Vec<u32>,
    seq: u64,
    scope_depth: u32,
    /// borrow token -> BorrowRec
    borrows: BTreeMap<u64, BorrowRec>,
    next_borrow: u64,
    // phase2 使用/归还面
    checkouts: BTreeMap<u64, Handle>,
    returned_checkouts: BTreeSet<u64>,
    next_checkout: u64,
    pins: BTreeSet<Handle>,
    send_sync: BTreeMap<Handle, (bool, bool)>,
    edges: BTreeMap<Handle, Vec<Handle>>,
    arenas: BTreeMap<u32, Vec<Handle>>,
    next_arena: u32,
    // phase3 两阶段借用预留 / 作用域借出深度
    reservations: BTreeMap<u64, Handle>,
    next_reservation: u64,
    // phase4 预留优先级/超时 (token -> (priority, deadline_tick))
    reservation_meta: BTreeMap<u64, (u64, u64)>,
    tick: u64,
    // phase5 预留等待者: (token, handle, priority, deadline, 入队 tick)
    reservation_waiters: Vec<(u64, Handle, u64, u64, u64)>,
    checkout_depth: BTreeMap<u64, u32>,
    pub total_allocs: u64,
    pub total_frees: u64,
    pub selinux_findings: u64,
    pub selinux_checks: u64,
}

impl Default for MemManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MemManager {
    pub fn new() -> Self {
        MemManager {
            budget: DynamicBudget::new(),
            slots: Vec::new(),
            free_slots: Vec::new(),
            seq: 0,
            scope_depth: 0,
            borrows: BTreeMap::new(),
            next_borrow: 1,
            checkouts: BTreeMap::new(),
            returned_checkouts: BTreeSet::new(),
            next_checkout: 1,
            pins: BTreeSet::new(),
            send_sync: BTreeMap::new(),
            edges: BTreeMap::new(),
            arenas: BTreeMap::new(),
            next_arena: 1,
            reservations: BTreeMap::new(),
            next_reservation: 1,
            reservation_meta: BTreeMap::new(),
            tick: 0,
            reservation_waiters: Vec::new(),
            checkout_depth: BTreeMap::new(),
            total_allocs: 0,
            total_frees: 0,
            selinux_findings: 0,
            selinux_checks: 0,
        }
    }

    /// SELinux 只放行: 恒 granted; would_deny 只记 finding, 不拒绝。
    pub fn selinux_check(&mut self, would_deny: bool) -> SelinuxVerdict {
        self.selinux_checks += 1;
        if would_deny {
            self.selinux_findings += 1;
        }
        SelinuxVerdict { granted: true, finding: would_deny }
    }

    fn slot(&self, h: Handle) -> MemResult<&Alloc> {
        match self.slots.get(h.id as usize) {
            Some(Some(a)) => {
                if a.generation != h.generation {
                    Err(MemError::StaleHandle)
                } else if !a.live {
                    Err(MemError::UseAfterFree)
                } else {
                    Ok(a)
                }
            }
            _ => Err(MemError::UnknownHandle),
        }
    }

    fn slot_mut(&mut self, h: Handle) -> MemResult<&mut Alloc> {
        // 先只读校验代际/存活, 再取可变引用 (借用检查友好)。
        let _ = self.slot(h)?;
        Ok(self.slots[h.id as usize].as_mut().unwrap())
    }

    /// 分配: 布局校验 -> 预算记账 (padded) -> 真实字节缓冲 (清零)。
    pub fn alloc(&mut self, size: u64, align: u64) -> MemResult<Handle> {
        let spec = layout(size, align)?;
        self.budget.charge(spec.padded)?;
        self.seq += 1;
        let (id, generation) = match self.free_slots.pop() {
            Some(id) => {
                let g = self.slots[id as usize].as_ref().map(|a| a.generation + 1).unwrap_or(1);
                (id, g)
            }
            None => {
                self.slots.push(None);
                ((self.slots.len() - 1) as u32, 1)
            }
        };
        self.slots[id as usize] = Some(Alloc {
            generation,
            live: true,
            spec,
            data: vec![0u8; size as usize],
            owner_epoch: 1,
            shared_borrows: 0,
            mut_borrow: false,
            strong: 1,
            weak: 0,
            born_seq: self.seq,
        });
        self.total_allocs += 1;
        Ok(Handle { id, generation })
    }

    /// 释放: 双重释放具名; 借用未结束时拒绝释放 (不入账)。
    pub fn free(&mut self, h: Handle) -> MemResult<()> {
        match self.slots.get(h.id as usize) {
            Some(Some(a)) if a.generation == h.generation && !a.live => {
                return Err(MemError::DoubleFree);
            }
            _ => {}
        }
        let a = self.slot(h)?;
        if a.shared_borrows > 0 || a.mut_borrow {
            return Err(MemError::BorrowOutlivesOwner);
        }
        // phase2: 借出未归还不得释放。
        if self.checkouts.values().any(|x| *x == h) {
            return Err(MemError::BorrowOutlivesOwner);
        }
        // phase3: 两阶段预留存活不得释放。
        if self.reserved(h) {
            return Err(MemError::BorrowOutlivesOwner);
        }
        let padded = a.spec.padded;
        let a = self.slots[h.id as usize].as_mut().unwrap();
        a.live = false;
        a.data.clear();
        a.data.shrink_to_fit();
        a.strong = 0;
        self.budget.discharge(padded);
        self.free_slots.push(h.id);
        self.total_frees += 1;
        self.pins.remove(&h);
        self.send_sync.remove(&h);
        // phase2: 出边强引用随释放归还 (级联 drop, 环内自边忽略)。
        if let Some(targets) = self.edges.remove(&h) {
            for t in targets {
                if t != h {
                    let _ = self.drop_strong(t);
                }
            }
        }
        Ok(())
    }

    /// 访问校验 (读/写/删全保留, 只校验存活与代际)。
    pub fn access(&self, h: Handle, _op: Access) -> MemResult<()> {
        self.slot(h).map(|_| ())
    }

    pub fn write(&mut self, h: Handle, offset: u64, bytes: &[u8]) -> MemResult<()> {
        let a = self.slot_mut(h)?;
        let end = offset.checked_add(bytes.len() as u64).ok_or(MemError::Overflow)?;
        if end > a.data.len() as u64 {
            return Err(MemError::OutOfBounds);
        }
        a.data[offset as usize..end as usize].copy_from_slice(bytes);
        Ok(())
    }

    pub fn read(&self, h: Handle, offset: u64, len: u64) -> MemResult<Vec<u8>> {
        let a = self.slot(h)?;
        let end = offset.checked_add(len).ok_or(MemError::Overflow)?;
        if end > a.data.len() as u64 {
            return Err(MemError::OutOfBounds);
        }
        Ok(a.data[offset as usize..end as usize].to_vec())
    }

    /// 删除: 清零后释放 (写/读/删保留面)。
    pub fn delete(&mut self, h: Handle) -> MemResult<()> {
        {
            let a = self.slot_mut(h)?;
            for b in a.data.iter_mut() {
                *b = 0;
            }
        }
        self.free(h)
    }

    // ---- 所有权 / 借用 / 生命周期 ----

    pub fn owner_epoch(&self, h: Handle) -> MemResult<u32> {
        Ok(self.slot(h)?.owner_epoch)
    }

    /// 所有权移动: epoch+1, 旧 owner token 此后 StaleOwner。
    pub fn move_owner(&mut self, h: Handle, from_epoch: u32) -> MemResult<u32> {
        let a = self.slot_mut(h)?;
        if a.owner_epoch != from_epoch {
            return Err(MemError::StaleOwner);
        }
        a.owner_epoch += 1;
        Ok(a.owner_epoch)
    }

    pub fn begin_scope(&mut self) -> u32 {
        self.scope_depth += 1;
        self.scope_depth
    }

    /// 作用域结束: 该深度借用全部失效并归还计数。
    pub fn end_scope(&mut self) -> MemResult<u32> {
        if self.scope_depth == 0 {
            return Err(MemError::StaleBorrow);
        }
        let depth = self.scope_depth;
        let mut tokens: Vec<u64> = self
            .borrows
            .iter()
            .filter(|(_, r)| r.depth == depth)
            .map(|(t, _)| *t)
            .collect();
        // phase2: 子借用 token 更大, 倒序先归还子再归还父。
        tokens.sort_unstable_by(|a, b| b.cmp(a));
        for t in tokens {
            let _ = self.end_borrow(t);
        }
        // phase3: 本作用域借出自动归还 (普通 checkout 深度 0 不受影响)。
        let scoped: Vec<u64> = self.checkout_depth.iter()
            .filter(|(_, d)| **d == depth).map(|(t, _)| *t).collect();
        for t in scoped {
            let _ = self.return_checkout(t);
        }
        self.scope_depth -= 1;
        Ok(depth)
    }

    fn new_borrow(&mut self, h: Handle, is_mut: bool, parent: Option<u64>) -> u64 {
        let token = self.next_borrow;
        self.next_borrow += 1;
        self.borrows.insert(token, BorrowRec {
            h, depth: self.scope_depth, is_mut, parent,
            suspended: false, children: 0,
        });
        token
    }

    /// 共享借用: 可变借用/借出存活时冲突。
    pub fn borrow_shared(&mut self, h: Handle) -> MemResult<u64> {
        if self.checkouts.values().any(|x| *x == h) {
            return Err(MemError::BorrowConflict);
        }
        let a = self.slot_mut(h)?;
        if a.mut_borrow {
            return Err(MemError::BorrowConflict);
        }
        a.shared_borrows += 1;
        Ok(self.new_borrow(h, false, None))
    }

    /// 可变借用: 任一借用/借出存活时冲突 (一写独占)。
    pub fn borrow_mut(&mut self, h: Handle) -> MemResult<u64> {
        if self.checkouts.values().any(|x| *x == h) || self.reserved(h) {
            return Err(MemError::BorrowConflict);
        }
        let a = self.slot_mut(h)?;
        if a.mut_borrow || a.shared_borrows > 0 {
            return Err(MemError::BorrowConflict);
        }
        a.mut_borrow = true;
        Ok(self.new_borrow(h, true, None))
    }

    /// phase2 重借用: 子借用存活期父挂起; 共享父不得升级可变子。
    pub fn reborrow(&mut self, parent: u64, want_mut: bool) -> MemResult<u64> {
        let (h, parent_mut, suspended) = match self.borrows.get(&parent) {
            Some(r) => (r.h, r.is_mut, r.suspended),
            None => return Err(MemError::StaleBorrow),
        };
        if suspended || (want_mut && !parent_mut) {
            return Err(MemError::BorrowConflict);
        }
        self.slot(h)?;
        if !want_mut {
            // 共享子计数 (含可变父的共享子, 父挂起保独占语义)。
            self.slots[h.id as usize].as_mut().unwrap().shared_borrows += 1;
        }
        if let Some(p) = self.borrows.get_mut(&parent) {
            p.suspended = true;
            p.children += 1;
        }
        Ok(self.new_borrow(h, want_mut, Some(parent)))
    }

    pub fn borrow_suspended(&self, token: u64) -> MemResult<bool> {
        self.borrows.get(&token).map(|r| r.suspended)
            .ok_or(MemError::StaleBorrow)
    }

    pub fn end_borrow(&mut self, token: u64) -> MemResult<()> {
        // phase2: 子借用未归还时父不得先结束。
        match self.borrows.get(&token) {
            Some(r) if r.children > 0 => return Err(MemError::BorrowConflict),
            Some(_) => {}
            None => return Err(MemError::StaleBorrow),
        }
        let rec = self.borrows.remove(&token).unwrap();
        if let Some(Some(a)) = self.slots.get_mut(rec.h.id as usize) {
            if a.generation == rec.h.generation {
                if rec.is_mut {
                    // 可变子的父仍持独占面, 只根借用清 mut 账。
                    if rec.parent.is_none() {
                        a.mut_borrow = false;
                    }
                } else {
                    a.shared_borrows = a.shared_borrows.saturating_sub(1);
                }
            }
        }
        if let Some(parent) = rec.parent {
            if let Some(p) = self.borrows.get_mut(&parent) {
                p.children = p.children.saturating_sub(1);
                if p.children == 0 {
                    p.suspended = false;
                }
            }
        }
        Ok(())
    }

    // ---- 引用计数 / 弱引用 ----

    pub fn clone_strong(&mut self, h: Handle) -> MemResult<u32> {
        let a = self.slot_mut(h)?;
        a.strong = a.strong.checked_add(1).ok_or(MemError::Overflow)?;
        Ok(a.strong)
    }

    pub fn downgrade(&mut self, h: Handle) -> MemResult<u32> {
        let a = self.slot_mut(h)?;
        a.weak = a.weak.checked_add(1).ok_or(MemError::Overflow)?;
        Ok(a.weak)
    }

    /// 弱引用升级: strong=0 (已释放) 时 WeakDead。
    pub fn upgrade(&mut self, h: Handle) -> MemResult<u32> {
        match self.slots.get(h.id as usize) {
            Some(Some(a)) if a.generation == h.generation => {
                if !a.live || a.strong == 0 {
                    return Err(MemError::WeakDead);
                }
            }
            Some(Some(_)) => return Err(MemError::StaleHandle),
            _ => return Err(MemError::UnknownHandle),
        }
        self.clone_strong(h)
    }

    /// 强引用递减: 归零即释放字节账 (借用存活时报错不入账)。
    pub fn drop_strong(&mut self, h: Handle) -> MemResult<u32> {
        let a = self.slot(h)?;
        if a.strong == 0 {
            return Err(MemError::RefUnderflow);
        }
        let next = a.strong - 1;
        if next == 0 {
            // free() 内含借用校验; 失败时 strong 不变。
            self.free(h)?;
            return Ok(0);
        }
        self.slots[h.id as usize].as_mut().unwrap().strong = next;
        Ok(next)
    }

    pub fn drop_weak(&mut self, h: Handle) -> MemResult<u32> {
        match self.slots.get_mut(h.id as usize) {
            Some(Some(a)) if a.generation == h.generation => {
                if a.weak == 0 {
                    return Err(MemError::RefUnderflow);
                }
                a.weak -= 1;
                Ok(a.weak)
            }
            Some(Some(_)) => Err(MemError::StaleHandle),
            _ => Err(MemError::UnknownHandle),
        }
    }

    /// 泄漏报告: 活分配 (id, padded, strong, born_seq), 按出生序。
    pub fn leak_report(&self) -> Vec<(u32, u64, u32, u64)> {
        let mut out: Vec<(u32, u64, u32, u64)> = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().filter(|a| a.live).map(|a| (i as u32, a.spec.padded, a.strong, a.born_seq)))
            .collect();
        out.sort_by_key(|x| x.3);
        out
    }

    pub fn live_bytes(&self) -> u64 {
        self.budget.used
    }

    // ---- phase2 使用 / 归还 ----

    /// 独占借出使用: 与任一借用/借出互斥, token 归还前独占。
    pub fn checkout(&mut self, h: Handle) -> MemResult<u64> {
        let a = self.slot(h)?;
        if a.shared_borrows > 0 || a.mut_borrow || self.reserved(h)
            || self.checkouts.values().any(|x| *x == h) {
            return Err(MemError::BorrowConflict);
        }
        let token = self.next_checkout;
        self.next_checkout += 1;
        self.checkouts.insert(token, h);
        self.checkout_depth.insert(token, 0);
        Ok(token)
    }

    /// 归还借出: 双重归还/未知 token 分别具名。
    pub fn return_checkout(&mut self, token: u64) -> MemResult<Handle> {
        if self.returned_checkouts.contains(&token) {
            return Err(MemError::DoubleReturn);
        }
        let h = self.checkouts.remove(&token)
            .ok_or(MemError::NotCheckedOut)?;
        self.checkout_depth.remove(&token);
        self.returned_checkouts.insert(token);
        Ok(h)
    }

    pub fn checkout_handle(&self, token: u64) -> MemResult<Handle> {
        self.checkouts.get(&token).copied()
            .ok_or(MemError::NotCheckedOut)
    }

    /// 借出期写: 归还后 token 写具名拒 (写面保留)。
    pub fn write_checked(&mut self, token: u64, offset: u64, bytes: &[u8])
        -> MemResult<()> {
        let h = self.checkout_handle(token)?;
        self.write(h, offset, bytes)
    }

    /// 借出期读: 归还后 token 读具名拒 (读面保留)。
    pub fn read_checked(&self, token: u64, offset: u64, len: u64)
        -> MemResult<Vec<u8>> {
        let h = self.checkout_handle(token)?;
        self.read(h, offset, len)
    }

    /// realloc: 保 min(旧,新) 数据、扩容清零、缩容归还预算差额;
    /// 借用/借出存活冲突, Pin 后增长 (可能搬移) 具名拒, 超上限
    /// 不改状态。同句柄/代际不变。
    pub fn realloc(&mut self, h: Handle, new_size: u64) -> MemResult<()> {
        let (align, old_size, old_padded) = {
            let a = self.slot(h)?;
            if a.shared_borrows > 0 || a.mut_borrow || self.reserved(h)
                || self.checkouts.values().any(|x| *x == h) {
                return Err(MemError::BorrowConflict);
            }
            (a.spec.align, a.spec.size, a.spec.padded)
        };
        if new_size > old_size && self.pins.contains(&h) {
            return Err(MemError::Pinned);
        }
        let spec = layout(new_size, align)?;
        if spec.padded > old_padded {
            self.budget.charge(spec.padded - old_padded)?;
        } else if spec.padded < old_padded {
            self.budget.discharge(old_padded - spec.padded);
        }
        let a = self.slots[h.id as usize].as_mut().unwrap();
        a.data.resize(new_size as usize, 0);
        a.spec = spec;
        Ok(())
    }

    // ---- phase2 Pin / Send / Sync ----

    pub fn pin(&mut self, h: Handle) -> MemResult<()> {
        self.slot(h)?;
        self.pins.insert(h);
        Ok(())
    }

    pub fn unpin(&mut self, h: Handle) -> MemResult<bool> {
        self.slot(h)?;
        Ok(self.pins.remove(&h))
    }

    pub fn is_pinned(&self, h: Handle) -> bool {
        self.pins.contains(&h)
    }

    /// 标记 Send/Sync 面 (默认双真); 跨线程/共享前校验具名。
    pub fn mark_send_sync(&mut self, h: Handle, send: bool, sync: bool)
        -> MemResult<()> {
        self.slot(h)?;
        self.send_sync.insert(h, (send, sync));
        Ok(())
    }

    pub fn check_send(&self, h: Handle) -> MemResult<()> {
        self.slot(h)?;
        if self.send_sync.get(&h).map(|x| x.0).unwrap_or(true) {
            Ok(())
        } else {
            Err(MemError::NotSend)
        }
    }

    pub fn check_sync(&self, h: Handle) -> MemResult<()> {
        self.slot(h)?;
        if self.send_sync.get(&h).map(|x| x.1).unwrap_or(true) {
            Ok(())
        } else {
            Err(MemError::NotSync)
        }
    }

    // ---- phase2 强引用边 / 环检测 ----

    /// 登记强引用边 from->to (to 的 strong+1, 边持有该引用)。
    pub fn link_strong(&mut self, from: Handle, to: Handle) -> MemResult<()> {
        self.slot(from)?;
        self.clone_strong(to)?;
        self.edges.entry(from).or_default().push(to);
        Ok(())
    }

    /// 解除一条强引用边并归还其 strong (归零级联释放)。
    pub fn unlink_strong(&mut self, from: Handle, to: Handle) -> MemResult<()> {
        let pos = self.edges.get(&from)
            .and_then(|v| v.iter().position(|x| *x == to))
            .ok_or(MemError::NoSuchEdge)?;
        self.edges.get_mut(&from).unwrap().remove(pos);
        let _ = self.drop_strong(to);
        Ok(())
    }

    /// 强引用环报告: 活节点间环 (每环 id 列表), 无环回空。
    pub fn cycle_report(&self) -> Vec<Vec<u32>> {
        #[derive(Clone, Copy, PartialEq)]
        enum Mark { White, Gray, Black }
        fn dfs(m: &MemManager, h: Handle, marks: &mut BTreeMap<Handle, Mark>,
               stack: &mut Vec<Handle>, out: &mut Vec<Vec<u32>>) {
            marks.insert(h, Mark::Gray);
            stack.push(h);
            if let Some(targets) = m.edges.get(&h) {
                for &t in targets {
                    if m.slot(t).is_err() {
                        continue;
                    }
                    match marks.get(&t).copied().unwrap_or(Mark::White) {
                        Mark::Gray => {
                            if let Some(i) = stack.iter().position(|x| *x == t) {
                                let cyc: Vec<u32> =
                                    stack[i..].iter().map(|x| x.id).collect();
                                let mut key = cyc.clone();
                                key.sort_unstable();
                                if !out.iter().any(|c: &Vec<u32>| {
                                    let mut k = c.clone();
                                    k.sort_unstable();
                                    k == key
                                }) {
                                    out.push(cyc);
                                }
                            }
                        }
                        Mark::White => dfs(m, t, marks, stack, out),
                        Mark::Black => {}
                    }
                }
            }
            stack.pop();
            marks.insert(h, Mark::Black);
        }
        let mut marks = BTreeMap::new();
        let mut out = Vec::new();
        let live: Vec<Handle> = self.slots.iter().enumerate()
            .filter_map(|(i, s)| s.as_ref().filter(|a| a.live)
                .map(|a| Handle { id: i as u32, generation: a.generation }))
            .collect();
        for h in live {
            if marks.get(&h).copied().unwrap_or(Mark::White) == Mark::White {
                dfs(self, h, &mut marks, &mut Vec::new(), &mut out);
            }
        }
        out
    }

    // ---- phase2 arena 批量归还 ----

    pub fn begin_arena(&mut self) -> u32 {
        let id = self.next_arena;
        self.next_arena += 1;
        self.arenas.insert(id, Vec::new());
        id
    }

    pub fn arena_alloc(&mut self, arena: u32, size: u64, align: u64)
        -> MemResult<Handle> {
        if !self.arenas.contains_key(&arena) {
            return Err(MemError::ArenaUnknown);
        }
        let h = self.alloc(size, align)?;
        self.arenas.get_mut(&arena).unwrap().push(h);
        Ok(h)
    }

    /// arena 全归还: 任一成员借用/借出未归还则整批拒不半归还;
    /// 已单独释放成员跳过。回报实际归还件数。
    pub fn arena_return_all(&mut self, arena: u32) -> MemResult<u64> {
        let members = self.arenas.remove(&arena)
            .ok_or(MemError::ArenaUnknown)?;
        for &h in &members {
            if let Ok(a) = self.slot(h) {
                if a.shared_borrows > 0 || a.mut_borrow
                    || self.checkouts.values().any(|x| *x == h) {
                    self.arenas.insert(arena, members);
                    return Err(MemError::BorrowOutlivesOwner);
                }
            }
        }
        let mut freed = 0u64;
        for h in members {
            if self.slot(h).is_ok() && self.free(h).is_ok() {
                freed += 1;
            }
        }
        Ok(freed)
    }

    // ---- phase3 两阶段借用 / 冲突诊断 / 作用域借出 ----

    fn reserved(&self, h: Handle) -> bool {
        self.reservations.values().any(|x| *x == h)
    }

    /// 两阶段借用预留: 预留期共享借用仍可读, 可变借用/借出/释放/
    /// realloc 被挡; 已有可变借用/借出/预留时预留本身冲突。
    pub fn reserve_two_phase(&mut self, h: Handle) -> MemResult<u64> {
        let a = self.slot(h)?;
        if a.mut_borrow || self.reserved(h)
            || self.checkouts.values().any(|x| *x == h) {
            return Err(MemError::BorrowConflict);
        }
        let token = self.next_reservation;
        self.next_reservation += 1;
        self.reservations.insert(token, h);
        // phase4: 普通预留默认优先级 0、永不超时。
        self.reservation_meta.insert(token, (0, u64::MAX));
        Ok(token)
    }

    /// 激活预留转独占可变借用: 共享借用未归还时冲突且预留保留,
    /// 归还后可重试。回报可变借用 token (end_borrow 归还)。
    pub fn activate_two_phase(&mut self, token: u64) -> MemResult<u64> {
        let h = self.reservations.get(&token).copied()
            .ok_or(MemError::StaleBorrow)?;
        let a = self.slot(h)?;
        if a.shared_borrows > 0 || a.mut_borrow
            || self.checkouts.values().any(|x| *x == h) {
            return Err(MemError::BorrowConflict);
        }
        self.reservations.remove(&token);
        self.reservation_meta.remove(&token);
        self.slots[h.id as usize].as_mut().unwrap().mut_borrow = true;
        Ok(self.new_borrow(h, true, None))
    }

    pub fn cancel_two_phase(&mut self, token: u64) -> MemResult<Handle> {
        self.reservation_meta.remove(&token);
        self.reservations.remove(&token).ok_or(MemError::StaleBorrow)
    }

    /// 作用域借出: end_scope 自动归还, 归还后 token 双重归还具名。
    /// 不在作用域内 (depth=0) 具名拒, 普通 checkout 不受影响。
    pub fn checkout_in_scope(&mut self, h: Handle) -> MemResult<u64> {
        if self.scope_depth == 0 {
            return Err(MemError::StaleBorrow);
        }
        let depth = self.scope_depth;
        let token = self.checkout(h)?;
        self.checkout_depth.insert(token, depth);
        Ok(token)
    }

    /// 借用冲突诊断定位: 一处看清谁挡住独占面 (只回报不改状态)。
    pub fn conflict_report(&self, h: Handle) -> MemResult<ConflictReport> {
        let a = self.slot(h)?;
        Ok(ConflictReport {
            shared_borrows: a.shared_borrows,
            mut_borrow: a.mut_borrow,
            checkouts: self.checkouts.values().filter(|x| **x == h)
                .count() as u64,
            reservations: self.reservations.values().filter(|x| **x == h)
                .count() as u64,
            pinned: self.pins.contains(&h),
            strong: a.strong,
            weak: a.weak,
            exclusive_ready: a.shared_borrows == 0 && !a.mut_borrow
                && !self.reserved(h)
                && !self.checkouts.values().any(|x| *x == h),
        })
    }

    // ---- phase4 借用深化: 明细定位 / 预留优先级超时 ----

    /// 冲突诊断定位到 token 与作用域深度: 谁挡独占面逐个点名
    /// (只回报不改状态)。reborrow 子借用以 parent 字段标明。
    pub fn conflict_detail(&self, h: Handle)
        -> MemResult<ConflictDetail> {
        let _ = self.slot(h)?;
        let mut shared_tokens = Vec::new();
        let mut mut_token = None;
        let mut borrow_rows = Vec::new();
        for (t, r) in &self.borrows {
            if r.h == h {
                if r.is_mut {
                    mut_token = Some(*t);
                } else {
                    shared_tokens.push(*t);
                }
                borrow_rows.push((*t, r.depth, r.is_mut, r.parent,
                                  r.suspended));
            }
        }
        let checkout_tokens: Vec<u64> = self.checkouts.iter()
            .filter(|(_, x)| **x == h).map(|(t, _)| *t).collect();
        let reservation_tokens: Vec<u64> = self.reservations.iter()
            .filter(|(_, x)| **x == h).map(|(t, _)| *t).collect();
        Ok(ConflictDetail {
            shared_tokens, mut_token, checkout_tokens,
            reservation_tokens, scope_depth: self.scope_depth,
            borrow_rows,
            exclusive_ready: self.conflict_report(h)?.exclusive_ready,
        })
    }

    /// 带优先级/超时的两阶段预留: ttl_ticks 为 None 永不超时;
    /// 优先级只排队列序 (reservation_queue), 不抢占已存预留
    /// (同句柄第二预留仍 BorrowConflict, 与 phase3 口径一致)。
    pub fn reserve_two_phase_prio(&mut self, h: Handle,
                                  priority: u64,
                                  ttl_ticks: Option<u64>)
        -> MemResult<u64> {
        let token = self.reserve_two_phase(h)?;
        let deadline = ttl_ticks
            .map(|ttl| self.tick.saturating_add(ttl))
            .unwrap_or(u64::MAX);
        self.reservation_meta.insert(token, (priority, deadline));
        Ok(token)
    }

    /// 推进逻辑时钟并回收过期预留 (deadline <= tick): 回报过期
    /// token 升序; 过期后句柄独占面恢复, 激活过期 token 具名拒。
    pub fn advance_tick(&mut self, steps: u64) -> Vec<u64> {
        self.tick = self.tick.saturating_add(steps);
        let expired: Vec<u64> = self.reservation_meta.iter()
            .filter(|(_, (_, d))| *d <= self.tick)
            .map(|(t, _)| *t).collect();
        for t in &expired {
            self.reservations.remove(t);
            self.reservation_meta.remove(t);
        }
        expired
    }

    pub fn current_tick(&self) -> u64 {
        self.tick
    }

    /// 预留队列序: 优先级降序、deadline 升序、token 升序。
    /// 回报 (token, handle, priority, deadline_tick)。
    pub fn reservation_queue(&self)
        -> Vec<(u64, Handle, u64, u64)> {
        let mut rows: Vec<(u64, Handle, u64, u64)> = self
            .reservations.iter()
            .map(|(t, h)| {
                let (p, d) = self.reservation_meta.get(t)
                    .copied().unwrap_or((0, u64::MAX));
                (*t, *h, p, d)
            })
            .collect();
        rows.sort_by(|a, b| b.2.cmp(&a.2)
            .then(a.3.cmp(&b.3)).then(a.0.cmp(&b.0)));
        rows
    }

    // ---- phase2 碎片率 ----

    pub fn fragmentation_report(&self) -> FragReport {
        let mut r = FragReport {
            live_count: 0, live_size: 0, live_padded: 0,
            internal_waste: 0, waste_permille: 0,
            free_slots: self.free_slots.len() as u64,
            slot_count: self.slots.len() as u64,
            largest_live: 0,
        };
        for s in &self.slots {
            if let Some(a) = s.as_ref().filter(|a| a.live) {
                r.live_count += 1;
                r.live_size += a.spec.size;
                r.live_padded += a.spec.padded;
                if a.spec.padded > r.largest_live {
                    r.largest_live = a.spec.padded;
                }
            }
        }
        r.internal_waste = r.live_padded - r.live_size;
        if r.live_padded > 0 {
            r.waste_permille = r.internal_waste * 1000 / r.live_padded;
        }
        r
    }
}

/// phase2 碎片率报告 (内部填充浪费面)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragReport {
    pub live_count: u64,
    pub live_size: u64,
    pub live_padded: u64,
    pub internal_waste: u64,
    pub waste_permille: u64,
    pub free_slots: u64,
    pub slot_count: u64,
    pub largest_live: u64,
}

/// phase2 size class: 最小 16 的 2 的幂分级 (checked)。
pub fn size_class(size: u64) -> MemResult<u64> {
    if size > (isize::MAX as u64) {
        return Err(MemError::Overflow);
    }
    size.max(16).checked_next_power_of_two()
        .ok_or(MemError::Overflow)
}

/// size class 浪费 permille。
pub fn size_class_waste_permille(size: u64) -> MemResult<u64> {
    let class = size_class(size)?;
    Ok((class - size) * 1000 / class)
}

/// phase3 借用冲突诊断报告。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictReport {
    pub shared_borrows: u32,
    pub mut_borrow: bool,
    pub checkouts: u64,
    pub reservations: u64,
    pub pinned: bool,
    pub strong: u32,
    pub weak: u32,
    pub exclusive_ready: bool,
}

/// phase3 外部碎片率报告 (free-list 面)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalFragReport {
    pub region: u64,
    pub free_bytes: u64,
    pub largest_free: u64,
    pub free_blocks: u64,
    pub live_count: u64,
    pub live_bytes: u64,
    pub deferred_count: u64,
    pub deferred_bytes: u64,
    /// (free - largest) * 1000 / free; free=0 时 0。
    pub frag_permille: u64,
}

/// phase3 free-list 分级分配器本体: 固定 region 内的偏移账。
/// 分配按 size class (最小 16 的 2 的幂) 取块、first-fit 分裂,
/// 归还与相邻空闲块合并; 延迟归还队列先登记后排空 (压力面)。
/// 只记偏移与字节账, 不持有真实 region 内存, 不冒充真分配器
/// 已接 guest 热路径; 写/读/删面在 MemManager 保留不变。
pub struct FreeList {
    region: u64,
    /// offset -> size, 已合并的空闲块 (互不相邻)。
    free_blocks: BTreeMap<u64, u64>,
    /// offset -> 实际占用字节 (含分裂余量 <16 时整块吞入)。
    live: BTreeMap<u64, u64>,
    /// 曾归还过的块起点, 复用计数面。
    ever_freed: BTreeSet<u64>,
    deferred: Vec<u64>,
    pub reuse_count: u64,
    pub split_count: u64,
    pub coalesce_count: u64,
}

impl FreeList {
    /// region 须为 16 的倍数且非零 (最小 size class 对齐面)。
    pub fn new(region: u64) -> MemResult<Self> {
        if region == 0 || region % 16 != 0 {
            return Err(MemError::BadAlign);
        }
        let mut free_blocks = BTreeMap::new();
        free_blocks.insert(0, region);
        Ok(FreeList {
            region, free_blocks, live: BTreeMap::new(),
            ever_freed: BTreeSet::new(), deferred: Vec::new(),
            reuse_count: 0, split_count: 0, coalesce_count: 0,
        })
    }

    /// 分配: 块大小 = size_class(size) 向上对齐 align; first-fit
    /// 找装得下的空闲块, 余量 >=16 分裂回空闲表, 否则整块占用。
    /// 无块装下回 OverCap 且不改状态。回报对齐后偏移。
    pub fn fl_alloc(&mut self, size: u64, align: u64) -> MemResult<u64> {
        let class = size_class(size)?;
        let need = align_up(class, align)?;
        let mut chosen: Option<(u64, u64, u64)> = None;
        for (&off, &sz) in &self.free_blocks {
            let aligned = align_up(off, align)?;
            if aligned + need <= off + sz {
                chosen = Some((off, sz, aligned));
                break;
            }
        }
        let (off, sz, aligned) = chosen.ok_or(MemError::OverCap)?;
        self.free_blocks.remove(&off);
        // 对齐前段余量回空闲表。
        if aligned > off {
            self.insert_free(off, aligned - off);
        }
        let tail = off + sz - (aligned + need);
        let occupied = if tail >= 16 {
            self.insert_free(aligned + need, tail);
            self.split_count += 1;
            need
        } else {
            need + tail
        };
        if self.ever_freed.contains(&aligned) {
            self.reuse_count += 1;
        }
        self.live.insert(aligned, occupied);
        Ok(aligned)
    }

    fn insert_free(&mut self, mut off: u64, mut sz: u64) {
        // 与前块合并。
        if let Some((&poff, &psz)) = self.free_blocks.range(..off).next_back() {
            if poff + psz == off {
                self.free_blocks.remove(&poff);
                off = poff;
                sz += psz;
                self.coalesce_count += 1;
            }
        }
        // 与后块合并。
        if let Some(&nsz) = self.free_blocks.get(&(off + sz)) {
            self.free_blocks.remove(&(off + sz));
            sz += nsz;
            self.coalesce_count += 1;
        }
        self.free_blocks.insert(off, sz);
    }

    /// 归还: 未知/已归还偏移 BadFree 具名; 延迟队列中偏移
    /// DeferredPending 具名 (须走 drain_deferred)。
    pub fn fl_free(&mut self, offset: u64) -> MemResult<u64> {
        if self.deferred.contains(&offset) {
            return Err(MemError::DeferredPending);
        }
        let sz = self.live.remove(&offset).ok_or(MemError::BadFree)?;
        self.ever_freed.insert(offset);
        self.insert_free(offset, sz);
        Ok(sz)
    }

    /// 延迟归还登记: 块仍占账 (不可复用), 排空时才真归还合并。
    /// 重复登记/未知偏移具名拒, 不半登记。
    pub fn defer_free(&mut self, offset: u64) -> MemResult<()> {
        if self.deferred.contains(&offset) {
            return Err(MemError::DeferredPending);
        }
        if !self.live.contains_key(&offset) {
            return Err(MemError::BadFree);
        }
        self.deferred.push(offset);
        Ok(())
    }

    /// 排空延迟队列至多 limit 件 (None=全排, 压力面); FIFO 序,
    /// 回报实际归还件数与字节。
    pub fn drain_deferred(&mut self, limit: Option<u64>)
        -> (u64, u64) {
        let n = limit.map(|l| (l as usize).min(self.deferred.len()))
            .unwrap_or(self.deferred.len());
        let batch: Vec<u64> = self.deferred.drain(..n).collect();
        let (mut count, mut bytes) = (0u64, 0u64);
        for off in batch {
            if let Some(sz) = self.live.remove(&off) {
                self.ever_freed.insert(off);
                self.insert_free(off, sz);
                count += 1;
                bytes += sz;
            }
        }
        (count, bytes)
    }

    pub fn external_fragmentation(&self) -> ExternalFragReport {
        let free_bytes: u64 = self.free_blocks.values().sum();
        let largest_free = self.free_blocks.values().copied()
            .max().unwrap_or(0);
        ExternalFragReport {
            region: self.region,
            free_bytes,
            largest_free,
            free_blocks: self.free_blocks.len() as u64,
            live_count: self.live.len() as u64,
            live_bytes: self.live.values().sum(),
            deferred_count: self.deferred.len() as u64,
            deferred_bytes: self.deferred.iter()
                .filter_map(|o| self.live.get(o)).sum(),
            frag_permille: if free_bytes > 0 {
                (free_bytes - largest_free) * 1000 / free_bytes
            } else { 0 },
        }
    }
}

/// phase4 冲突明细: token 级定位 (borrow_rows 每行
/// (token, scope_depth, is_mut, parent, suspended))。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictDetail {
    pub shared_tokens: Vec<u64>,
    pub mut_token: Option<u64>,
    pub checkout_tokens: Vec<u64>,
    pub reservation_tokens: Vec<u64>,
    pub scope_depth: u32,
    pub borrow_rows: Vec<(u64, u32, bool, Option<u64>, bool)>,
    pub exclusive_ready: bool,
}

/// phase4 memsz 对账报告: 单账 committed 与 guest 观测提交档比对。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemszReport {
    pub committed: u64,
    pub guest_committed: u64,
    pub observed: u64,
    /// observed - committed (正=guest 多报, 负=guest 少报)。
    pub drift: i64,
    pub in_bounds: bool,
    pub used: u64,
    pub headroom: u64,
    pub grows: u64,
}

/// phase4 memsz 增长面同源单账: DynamicBudget 是唯一账本,
/// guest 提交档 guest_committed 恒随账本 committed 同步更新
/// (ensure/charge 同一入口), 不再两处各记一份。观测值对账
/// 只回报漂移不改账; 超 1GiB 需求 OverCap 不改状态。
/// 仍为记账层, 未接解释器 memsz 热路径, 不冒充已消费。
pub struct MemszLedger {
    pub budget: DynamicBudget,
    guest_committed: u64,
    pub syncs: u64,
    pub drift_events: u64,
}

impl Default for MemszLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl MemszLedger {
    pub fn new() -> Self {
        MemszLedger {
            budget: DynamicBudget::new(),
            guest_committed: MIN_COMMIT,
            syncs: 0,
            drift_events: 0,
        }
    }

    /// 为 guest 需求扩容并同步提交档 (倍增 256MiB->1GiB)。
    pub fn memsz_ensure(&mut self, need: u64) -> MemResult<u64> {
        self.budget.ensure(need)?;
        self.guest_committed = self.budget.committed;
        self.syncs += 1;
        Ok(self.guest_committed)
    }

    pub fn memsz_charge(&mut self, bytes: u64) -> MemResult<u64> {
        self.budget.charge(bytes)?;
        self.guest_committed = self.budget.committed;
        self.syncs += 1;
        Ok(self.guest_committed)
    }

    pub fn memsz_discharge(&mut self, bytes: u64) {
        self.budget.discharge(bytes);
        // 提交档不回缩 (与解释器只增不减口径一致), used 归还记账。
    }

    pub fn guest_committed(&self) -> u64 {
        self.guest_committed
    }

    /// 与 guest 侧观测提交档对账: 漂移点名计数, 账本不被观测改写。
    pub fn memsz_reconcile(&mut self, observed: u64) -> MemszReport {
        let committed = self.budget.committed;
        let drift = observed as i64 - committed as i64;
        if drift != 0 {
            self.drift_events += 1;
        }
        MemszReport {
            committed,
            guest_committed: self.guest_committed,
            observed,
            drift,
            in_bounds: (MIN_COMMIT..=MAX_COMMIT).contains(&observed)
                && observed.is_power_of_two(),
            used: self.budget.used,
            headroom: self.budget.headroom(),
            grows: self.budget.grows,
        }
    }
}

/// phase4 压力排空报告。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureReport {
    pub drained_count: u64,
    pub drained_bytes: u64,
    pub free_permille: u64,
    pub deferred_left: u64,
}

/// phase4 FreeList 与 MemManager 合一: 一次分配同时落句柄账
/// (所有权/借用/checkout/写读删) 与偏移账 (size class 槽复用/
/// 分裂/合并/延迟归还); 任一账失败回滚另一账不半登记。
/// 延迟归还联动: 借出/借用存活时 defer_return 具名拒;
/// 压力自动排空: 空闲率低于阈值时排空延迟队列。
pub struct ManagedRegion {
    pub manager: MemManager,
    pub freelist: FreeList,
    offsets: BTreeMap<Handle, u64>,
    /// 已登记延迟归还的句柄 (排空时转入 drained_handles)。
    deferred_handles: BTreeSet<Handle>,
    /// 偏移账已排空归还、句柄账待收尾的句柄。
    drained_handles: BTreeSet<Handle>,
    /// 空闲 permille 低于此值触发压力排空 (默认 250)。
    pub pressure_threshold_permille: u64,
    pub pressure_drains: u64,
    // phase5 合一 arena 登记: arena id -> 成员句柄 (双账同归还)
    managed_arenas: BTreeMap<u32, Vec<Handle>>,
    next_managed_arena: u32,
}

impl ManagedRegion {
    pub fn new(region: u64) -> MemResult<Self> {
        Ok(ManagedRegion {
            manager: MemManager::new(),
            freelist: FreeList::new(region)?,
            offsets: BTreeMap::new(),
            deferred_handles: BTreeSet::new(),
            drained_handles: BTreeSet::new(),
            pressure_threshold_permille: 250,
            pressure_drains: 0,
            managed_arenas: BTreeMap::new(),
            next_managed_arena: 1,
        })
    }

    /// 合一分配: 先句柄账后偏移账, 偏移账 OverCap 回滚句柄账
    /// (预算归还), 不留半登记。回报 (句柄, 偏移)。
    pub fn alloc_managed(&mut self, size: u64, align: u64)
        -> MemResult<(Handle, u64)> {
        let h = self.manager.alloc(size, align)?;
        match self.freelist.fl_alloc(size, align) {
            Ok(off) => {
                self.offsets.insert(h, off);
                Ok((h, off))
            }
            Err(e) => {
                let _ = self.manager.free(h);
                Err(e)
            }
        }
    }

    pub fn offset_of(&self, h: Handle) -> Option<u64> {
        self.offsets.get(&h).copied()
    }

    /// 合一归还: 句柄账释放 (借用/借出挡沿用) 后偏移账归还合并。
    pub fn free_managed(&mut self, h: Handle) -> MemResult<u64> {
        if !self.offsets.contains_key(&h)
            && !self.drained_handles.contains(&h) {
            return Err(MemError::UnknownHandle);
        }
        self.manager.free(h)?;
        self.deferred_handles.remove(&h);
        if self.drained_handles.remove(&h) {
            return Ok(0); // 偏移账已排空归还, 只收尾句柄账
        }
        let off = self.offsets.remove(&h).unwrap();
        self.freelist.fl_free(off)
    }

    /// 排空延迟队列并同步句柄侧账 (偏移账归还、句柄转 drained)。
    fn drain_sync(&mut self) -> (u64, u64) {
        let (c, b) = self.freelist.drain_deferred(None);
        if c > 0 {
            let done: Vec<Handle> = self.deferred_handles
                .iter().copied().collect();
            for h in done {
                self.deferred_handles.remove(&h);
                self.offsets.remove(&h);
                self.drained_handles.insert(h);
            }
        }
        (c, b)
    }

    /// 延迟归还联动: checkout/借用/预留存活时具名拒不登记;
    /// 登记后偏移占账不可复用, 句柄账仍活 (写/读保留),
    /// drain 后须 free_managed 收尾句柄账。
    pub fn defer_return(&mut self, h: Handle) -> MemResult<()> {
        let off = self.offsets.get(&h).copied()
            .ok_or(MemError::UnknownHandle)?;
        let detail = self.manager.conflict_detail(h)?;
        if !detail.exclusive_ready {
            return Err(MemError::BorrowConflict);
        }
        self.freelist.defer_free(off)?;
        self.deferred_handles.insert(h);
        Ok(())
    }

    /// 压力自动排空: 空闲率 < 阈值且有延迟队列时全排;
    /// 否则不排空只回报现状 (不冒充已回收)。
    pub fn pressure_drain(&mut self) -> PressureReport {
        let frag = self.freelist.external_fragmentation();
        let free_permille = if frag.region > 0 {
            frag.free_bytes * 1000 / frag.region
        } else { 0 };
        let (mut drained_count, mut drained_bytes) = (0u64, 0u64);
        if free_permille < self.pressure_threshold_permille
            && frag.deferred_count > 0 {
            let (c, b) = self.drain_sync();
            drained_count = c;
            drained_bytes = b;
            self.pressure_drains += 1;
        }
        PressureReport {
            drained_count,
            drained_bytes,
            free_permille,
            deferred_left: self.freelist
                .external_fragmentation().deferred_count,
        }
    }

    /// 压力下分配: 偏移账装不下时先排空延迟队列再重试一次;
    /// 仍装不下回 OverCap 且句柄账已回滚。
    pub fn alloc_under_pressure(&mut self, size: u64, align: u64)
        -> MemResult<(Handle, u64)> {
        match self.alloc_managed(size, align) {
            Ok(v) => Ok(v),
            Err(MemError::OverCap) => {
                let (c, _) = self.drain_sync();
                if c == 0 {
                    return Err(MemError::OverCap);
                }
                self.pressure_drains += 1;
                self.alloc_managed(size, align)
            }
            Err(e) => Err(e),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelinuxVerdict {
    pub granted: bool,
    pub finding: bool,
}

/// C ABI: 布局填充计算。返回 0 成功 / 负错误码; out 为 NULL 回 -1。
///
/// # Safety
/// `out_padded` 须为可写 u64 指针或 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_mem_layout(size: u64, align: u64, out_padded: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_padded.is_null() {
            return -1;
        }
        match layout(size, align) {
            Ok(spec) => {
                *out_padded = spec.padded;
                0
            }
            Err(MemError::BadAlign) => -2,
            Err(_) => -3,
        }
    })
    .unwrap_or(-9)
}

/// C ABI: 预算口径 (min, max) 打包回报, 供 C 侧对账。
#[unsafe(no_mangle)]
pub extern "C" fn uk_rust_mem_budget_bounds(out_min: *mut u64, out_max: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_min.is_null() || out_max.is_null() {
            return -1;
        }
        unsafe {
            *out_min = MIN_COMMIT;
            *out_max = MAX_COMMIT;
        }
        0
    })
    .unwrap_or(-9)
}

/// phase2 C ABI: size class 计算。返回 0 成功 / -1 NULL / -3 溢出。
///
/// # Safety
/// `out_class` 须为可写 u64 指针或 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_mem_size_class(size: u64, out_class: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_class.is_null() {
            return -1;
        }
        match size_class(size) {
            Ok(class) => {
                *out_class = class;
                0
            }
            Err(_) => -3,
        }
    })
    .unwrap_or(-9)
}

// ---- phase5: memsz 单账 C ABI / arena 联动 / 分级排空 / 公平队列 ----

/// phase5 memsz 提交档纯计算: need 落入的倍增档
/// (256MiB 起、1GiB 上限, 与 DynamicBudget.ensure 同口径);
/// need 超上限 OverCap 具名, 不冒充已扩容。
pub fn memsz_committed_for(need: u64) -> MemResult<u64> {
    if need > MAX_COMMIT {
        return Err(MemError::OverCap);
    }
    let mut committed = MIN_COMMIT;
    while committed < need {
        committed *= 2;
    }
    Ok(committed)
}

/// phase5 memsz 对账纯计算: (drift=observed-committed, observed
/// 是否在 [256MiB,1GiB] 且为 2 的幂)。只回报不改账。
pub fn memsz_drift(committed: u64, observed: u64) -> (i64, bool) {
    (observed as i64 - committed as i64,
     (MIN_COMMIT..=MAX_COMMIT).contains(&observed)
         && observed.is_power_of_two())
}

/// phase5 冲突明细打包: 各计数截断 255 后按字节打包
/// [shared|mut|checkouts|reservations|scope_depth|exclusive_ready]
/// (低字节起), 供 C 侧一字回报谁挡独占面。
pub fn conflict_pack(shared: u64, mut_present: bool, checkouts: u64,
                     reservations: u64, scope_depth: u64) -> u64 {
    let cap = |v: u64| v.min(255);
    let ready = shared == 0 && !mut_present && checkouts == 0
        && reservations == 0;
    cap(shared) | ((mut_present as u64) << 8) | (cap(checkouts) << 16)
        | (cap(reservations) << 24) | (cap(scope_depth) << 32)
        | ((ready as u64) << 40)
}

/// phase5 C ABI: memsz 提交档。0 成功 / -1 NULL / -3 超上限。
///
/// # Safety
/// `out_committed` 须为可写 u64 指针或 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_mem_memsz_committed(
    need: u64, out_committed: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_committed.is_null() {
            return -1;
        }
        match memsz_committed_for(need) {
            Ok(c) => {
                *out_committed = c;
                0
            }
            Err(_) => -3,
        }
    })
    .unwrap_or(-9)
}

/// phase5 C ABI: memsz 对账漂移/界内打包回报。0 成功 / -1 NULL。
///
/// # Safety
/// `out_drift`/`out_in_bounds` 须为可写指针或 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_mem_memsz_reconcile(
    committed: u64, observed: u64, out_drift: *mut i64,
    out_in_bounds: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_drift.is_null() || out_in_bounds.is_null() {
            return -1;
        }
        let (drift, in_bounds) = memsz_drift(committed, observed);
        *out_drift = drift;
        *out_in_bounds = in_bounds as u64;
        0
    })
    .unwrap_or(-9)
}

/// phase5 C ABI: 冲突明细一字打包。0 成功 / -1 NULL。
///
/// # Safety
/// `out_packed` 须为可写 u64 指针或 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_mem_conflict_pack(
    shared: u64, mut_present: u64, checkouts: u64, reservations: u64,
    scope_depth: u64, out_packed: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_packed.is_null() {
            return -1;
        }
        *out_packed = conflict_pack(shared, mut_present != 0, checkouts,
                                     reservations, scope_depth);
        0
    })
    .unwrap_or(-9)
}

/// phase5 分级排空报告: level 0 不排 / 1 排四分之一 /
/// 2 排二分之一 / 3 全排 (碎片率高时升一级, 上限 3)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GradedPressureReport {
    pub level: u64,
    pub drained_count: u64,
    pub drained_bytes: u64,
    pub free_permille: u64,
    pub frag_permille: u64,
    pub deferred_left: u64,
}

impl ManagedRegion {
    /// phase5 合一 arena 开启 (成员双账登记, 批量归还同源)。
    pub fn begin_managed_arena(&mut self) -> u32 {
        let id = self.next_managed_arena;
        self.next_managed_arena += 1;
        self.managed_arenas.insert(id, Vec::new());
        id
    }

    /// phase5 合一 arena 分配: 双账登记后成员入 arena 表;
    /// arena 未知 ArenaUnknown, 分配失败不登记。
    pub fn arena_alloc_managed(&mut self, arena: u32, size: u64,
                               align: u64)
        -> MemResult<(Handle, u64)> {
        if !self.managed_arenas.contains_key(&arena) {
            return Err(MemError::ArenaUnknown);
        }
        let (h, off) = self.alloc_managed(size, align)?;
        self.managed_arenas.get_mut(&arena).unwrap().push(h);
        Ok((h, off))
    }

    /// phase5 arena 批量归还同步偏移账: 任一成员借用/借出/预留
    /// 存活整批拒不半归还 (arena 表保留); 延迟归还成员先排空
    /// 再收尾; 已单独释放成员跳过。回报 (归还件数, 偏移字节)。
    pub fn arena_return_managed(&mut self, arena: u32)
        -> MemResult<(u64, u64)> {
        let members = self.managed_arenas.get(&arena).cloned()
            .ok_or(MemError::ArenaUnknown)?;
        for &h in &members {
            if self.offsets.contains_key(&h)
                && !self.deferred_handles.contains(&h) {
                let detail = self.manager.conflict_detail(h)?;
                if !detail.exclusive_ready {
                    return Err(MemError::BorrowOutlivesOwner);
                }
            }
        }
        self.managed_arenas.remove(&arena);
        if members.iter()
            .any(|h| self.deferred_handles.contains(h)) {
            self.drain_sync();
        }
        let (mut freed, mut bytes) = (0u64, 0u64);
        for h in members {
            if self.offsets.contains_key(&h)
                || self.drained_handles.contains(&h) {
                if let Ok(b) = self.free_managed(h) {
                    freed += 1;
                    bytes += b;
                }
            }
        }
        Ok((freed, bytes))
    }

    /// 限量排空并同步句柄账: 只动 FIFO 前 limit 件,
    /// 其余延迟登记原样保留 (不误转 drained)。
    fn drain_sync_limit(&mut self, limit: u64) -> (u64, u64) {
        let batch: Vec<u64> = self.freelist.deferred.iter()
            .take(limit as usize).copied().collect();
        let (c, b) = self.freelist.drain_deferred(Some(limit));
        for off in batch {
            if let Some(h) = self.offsets.iter()
                .find(|(_, o)| **o == off).map(|(h, _)| *h) {
                self.deferred_handles.remove(&h);
                self.offsets.remove(&h);
                self.drained_handles.insert(h);
            }
        }
        (c, b)
    }

    /// phase5 压力分级排空: 空闲率 >=500‰ 不排; 250..500 排
    /// 四分之一; 100..250 排二分之一; <100 全排; 外部碎片率
    /// >=500‰ 且有延迟队列时升一级 (上限 3)。无延迟队列不
    /// 冒充回收 (drained=0, level 如实回报)。
    pub fn pressure_drain_graded(&mut self) -> GradedPressureReport {
        let frag = self.freelist.external_fragmentation();
        let free_permille = if frag.region > 0 {
            frag.free_bytes * 1000 / frag.region
        } else { 0 };
        let mut level = if free_permille >= 500 {
            0
        } else if free_permille >= 250 {
            1
        } else if free_permille >= 100 {
            2
        } else {
            3
        };
        if level > 0 && level < 3 && frag.frag_permille >= 500 {
            level += 1;
        }
        let n = frag.deferred_count;
        let limit = match level {
            0 => 0,
            1 => n.div_ceil(4),
            2 => n.div_ceil(2),
            _ => n,
        };
        let (mut drained_count, mut drained_bytes) = (0u64, 0u64);
        if limit > 0 {
            let (c, b) = self.drain_sync_limit(limit);
            drained_count = c;
            drained_bytes = b;
            if c > 0 {
                self.pressure_drains += 1;
            }
        }
        GradedPressureReport {
            level,
            drained_count,
            drained_bytes,
            free_permille,
            frag_permille: frag.frag_permille,
            deferred_left: self.freelist
                .external_fragmentation().deferred_count,
        }
    }
}

impl MemManager {
    /// 有效优先级: 基础优先级 + 等待老化 (每 8 tick +1),
    /// 防低优先级等待者饿死 (公平面)。
    fn waiter_effective(&self, priority: u64, enqueued: u64) -> u64 {
        priority + self.tick.saturating_sub(enqueued) / 8
    }

    /// phase5 预留等待者登记: 句柄独占面空闲且无预留时直接
    /// 授予预留; 被预留/可变借用/借出挡时入公平等待队列
    /// (不拒), 晋升走 promote_waiters。回报 token。
    pub fn reserve_waiter(&mut self, h: Handle, priority: u64,
                          ttl_ticks: Option<u64>) -> MemResult<u64> {
        let a = self.slot(h)?;
        let deadline = ttl_ticks
            .map(|ttl| self.tick.saturating_add(ttl))
            .unwrap_or(u64::MAX);
        if !a.mut_borrow && !self.reserved(h)
            && !self.checkouts.values().any(|x| *x == h) {
            let token = self.reserve_two_phase(h)?;
            self.reservation_meta.insert(token, (priority, deadline));
            return Ok(token);
        }
        let token = self.next_reservation;
        self.next_reservation += 1;
        self.reservation_waiters
            .push((token, h, priority, deadline, self.tick));
        Ok(token)
    }

    /// phase5 等待队列公平序: 有效优先级 (含老化) 降序、
    /// deadline 升序、token 升序。回报
    /// (token, handle, 有效优先级, deadline_tick)。
    pub fn waiter_queue(&self) -> Vec<(u64, Handle, u64, u64)> {
        let mut rows: Vec<(u64, Handle, u64, u64)> = self
            .reservation_waiters.iter()
            .map(|(t, h, p, d, enq)| {
                (*t, *h, self.waiter_effective(*p, *enq), *d)
            })
            .collect();
        rows.sort_by(|a, b| b.2.cmp(&a.2)
            .then(a.3.cmp(&b.3)).then(a.0.cmp(&b.0)));
        rows
    }

    /// phase5 等待者晋升: 先回收过期等待者, 再按公平序逐个
    /// 授予独占面已空闲句柄的队首等待者 (每句柄一笔),
    /// 回报本轮授予 token (公平序)。
    pub fn promote_waiters(&mut self) -> Vec<u64> {
        self.reservation_waiters
            .retain(|(_, _, _, d, _)| *d > self.tick);
        let mut granted = Vec::new();
        for (token, h, _, _) in self.waiter_queue() {
            let ready = self.slot(h).map(|a| !a.mut_borrow)
                .unwrap_or(false)
                && !self.reserved(h)
                && !self.checkouts.values().any(|x| *x == h);
            if ready {
                if let Some(pos) = self.reservation_waiters.iter()
                    .position(|(t, _, _, _, _)| *t == token) {
                    let (_, _, prio, deadline, _) =
                        self.reservation_waiters.remove(pos);
                    self.reservations.insert(token, h);
                    self.reservation_meta.insert(token, (prio, deadline));
                    granted.push(token);
                }
            }
        }
        granted
    }

    /// 取消等待者登记; 未知 token StaleBorrow 具名。
    pub fn cancel_waiter(&mut self, token: u64) -> MemResult<Handle> {
        if let Some(pos) = self.reservation_waiters.iter()
            .position(|(t, _, _, _, _)| *t == token) {
            Ok(self.reservation_waiters.remove(pos).1)
        } else {
            Err(MemError::StaleBorrow)
        }
    }

    /// phase5 预留抢占: 新优先级严格高于现存预留且无可变
    /// 借用/借出挡时, 撤销旧预留授予新预留, 回报
    /// (新 token, Some(被抢占 token)); 否则入等待队列回报
    /// (等待 token, None), 不冒充已抢占。共享借用不挡
    /// (预留语义沿 phase3)。
    pub fn preempt_reservation(&mut self, h: Handle, priority: u64,
                               ttl_ticks: Option<u64>)
        -> MemResult<(u64, Option<u64>)> {
        let existing = self.reservations.iter()
            .find(|(_, x)| **x == h).map(|(t, _)| *t);
        if let Some(old) = existing {
            let old_prio = self.reservation_meta.get(&old)
                .map(|(p, _)| *p).unwrap_or(0);
            let a = self.slot(h)?;
            if priority > old_prio && !a.mut_borrow
                && !self.checkouts.values().any(|x| *x == h) {
                self.reservations.remove(&old);
                self.reservation_meta.remove(&old);
                let token = self.reserve_waiter(h, priority, ttl_ticks)?;
                return Ok((token, Some(old)));
            }
        }
        let token = self.reserve_waiter(h, priority, ttl_ticks)?;
        Ok((token, None))
    }
}


// ---- phase6: memsz 观测对账 / 冲突解包 / 阈值调参 /
// ---- 统一回收与抢占入队 / arena realloc 借用联动 ----

/// phase6 memsz 观测对账报告: 解释器需求 need 对应的期望提交档
/// 与 guest 观测提交档 observed 比对 (接线评估面, 只回报不改账;
/// 未接解释器 memsz 热路径, 不冒充已消费)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemszObserveReport {
    pub need: u64,
    pub expected_committed: u64,
    pub observed: u64,
    /// observed - expected_committed (正=guest 多报, 负=少报)。
    pub drift: i64,
    pub in_bounds: bool,
    pub matches: bool,
}

/// phase6 memsz 需求/观测对账纯计算: 期望档与单账 ensure 同口径
/// (256MiB 起倍增、1GiB 上限), need 超上限 OverCap 具名。
pub fn memsz_observe(need: u64, observed: u64)
    -> MemResult<MemszObserveReport> {
    let expected = memsz_committed_for(need)?;
    let (drift, in_bounds) = memsz_drift(expected, observed);
    Ok(MemszObserveReport {
        need,
        expected_committed: expected,
        observed,
        drift,
        in_bounds,
        matches: drift == 0 && in_bounds,
    })
}

/// phase6 冲突打包字段 (conflict_pack 的逆面, C 侧消费对账)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictPackFields {
    pub shared: u64,
    pub mut_present: bool,
    pub checkouts: u64,
    pub reservations: u64,
    pub scope_depth: u64,
    pub exclusive_ready: bool,
}

/// phase6 冲突打包解包: 高位保留位非零 Overflow 具名拒,
/// 不静默吞未知位 (打包口径漂移当场点名)。
pub fn conflict_unpack(packed: u64) -> MemResult<ConflictPackFields> {
    if packed >> 41 != 0 {
        return Err(MemError::Overflow);
    }
    Ok(ConflictPackFields {
        shared: packed & 0xff,
        mut_present: (packed >> 8) & 1 != 0,
        checkouts: (packed >> 16) & 0xff,
        reservations: (packed >> 24) & 0xff,
        scope_depth: (packed >> 32) & 0xff,
        exclusive_ready: (packed >> 40) & 1 != 0,
    })
}

/// phase6 C ABI: memsz 需求/观测对账。0 成功 / -1 NULL / -3 超上限。
///
/// # Safety
/// 三个 out 指针须为可写指针或 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_mem_memsz_observe(
    need: u64, observed: u64, out_expected: *mut u64,
    out_drift: *mut i64, out_in_bounds: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_expected.is_null() || out_drift.is_null()
            || out_in_bounds.is_null() {
            return -1;
        }
        match memsz_observe(need, observed) {
            Ok(r) => {
                *out_expected = r.expected_committed;
                *out_drift = r.drift;
                *out_in_bounds = r.in_bounds as u64;
                0
            }
            Err(_) => -3,
        }
    })
    .unwrap_or(-9)
}

/// phase6 C ABI: 冲突打包解包, 六字段依次写入 out_fields[0..6]
/// (shared/mut/checkouts/reservations/scope_depth/exclusive_ready)。
/// 0 成功 / -1 NULL / -2 保留位非零。
///
/// # Safety
/// `out_fields` 须指向至少 6 个可写 u64 或为 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_mem_conflict_unpack(
    packed: u64, out_fields: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_fields.is_null() {
            return -1;
        }
        match conflict_unpack(packed) {
            Ok(f) => {
                let vals = [f.shared, f.mut_present as u64,
                            f.checkouts, f.reservations,
                            f.scope_depth, f.exclusive_ready as u64];
                for (i, v) in vals.iter().enumerate() {
                    *out_fields.add(i) = *v;
                }
                0
            }
            Err(_) => -2,
        }
    })
    .unwrap_or(-9)
}

/// phase6 分级排空阈值面: 空闲率 (permille) 低于 level1_below
/// 起排四分之一、低于 level2_below 排二分之一、低于
/// level3_below 全排; 外部碎片率 >= frag_bump_permille 时
/// level 升一级 (上限 3)。默认与 phase5 定版一致
/// (500/250/100/500), 调参不改 phase5 入口行为。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GradedThresholds {
    pub level1_below: u64,
    pub level2_below: u64,
    pub level3_below: u64,
    pub frag_bump_permille: u64,
}

impl Default for GradedThresholds {
    fn default() -> Self {
        GradedThresholds {
            level1_below: 500,
            level2_below: 250,
            level3_below: 100,
            frag_bump_permille: 500,
        }
    }
}

impl GradedThresholds {
    fn validate(&self) -> MemResult<()> {
        if self.level1_below > 1000
            || self.level2_below >= self.level1_below
            || self.level3_below >= self.level2_below
            || self.frag_bump_permille > 1000 {
            return Err(MemError::BadThreshold);
        }
        Ok(())
    }
}

/// phase6 统一 tick 回收报告: 同一 deadline 口径
/// (deadline <= tick) 同时回收过期预留与过期等待者。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickReclaimReport {
    pub tick: u64,
    pub expired_reservations: Vec<u64>,
    pub expired_waiters: Vec<u64>,
}

impl MemManager {
    /// phase6 冲突明细句柄级打包: conflict_report 计数 +
    /// 作用域深度一字回报 (与 C ABI conflict_pack 同源)。
    pub fn conflict_pack_detail(&self, h: Handle) -> MemResult<u64> {
        let r = self.conflict_report(h)?;
        Ok(conflict_pack(r.shared_borrows as u64, r.mut_borrow,
                         r.checkouts, r.reservations,
                         self.scope_depth as u64))
    }

    /// phase6 预留/等待者统一 tick 回收: 推进逻辑时钟一次,
    /// 过期预留与过期等待者同 deadline 口径一并回收并分账
    /// 回报 (token 升序); 未过期者原样保留。advance_tick
    /// 旧入口保留 (只回收预留), 新接线走统一入口不两处各记。
    pub fn advance_tick_unified(&mut self, steps: u64)
        -> TickReclaimReport {
        self.tick = self.tick.saturating_add(steps);
        let expired_reservations: Vec<u64> = self.reservation_meta
            .iter()
            .filter(|(_, (_, d))| *d <= self.tick)
            .map(|(t, _)| *t).collect();
        for t in &expired_reservations {
            self.reservations.remove(t);
            self.reservation_meta.remove(t);
        }
        let mut expired_waiters: Vec<u64> = Vec::new();
        self.reservation_waiters.retain(|(t, _, _, d, _)| {
            if *d <= self.tick {
                expired_waiters.push(*t);
                false
            } else {
                true
            }
        });
        expired_waiters.sort_unstable();
        TickReclaimReport {
            tick: self.tick,
            expired_reservations,
            expired_waiters,
        }
    }

    /// phase6 预留抢占 + 被抢占者自动入队: 抢占成功时旧预留
    /// 以原优先级、剩余 ttl (deadline 绝对值不变) 自动登记为
    /// 等待者, 回报 (新 token, Some(被抢占 token),
    /// Some(入队等待 token)); 未抢占 (优先级未严格更高或被
    /// 借用/借出挡) 时沿 phase5 入队口径回报
    /// (等待 token, None, None), 不冒充已抢占/已入队旧预留。
    /// 被抢占旧 token 本身仍 StaleBorrow, 入队为新 token。
    pub fn preempt_reservation_requeue(&mut self, h: Handle,
                                       priority: u64,
                                       ttl_ticks: Option<u64>)
        -> MemResult<(u64, Option<u64>, Option<u64>)> {
        let captured = self.reservations.iter()
            .find(|(_, x)| **x == h)
            .map(|(t, _)| (*t, self.reservation_meta.get(t)
                .copied().unwrap_or((0, u64::MAX))));
        let (token, preempted) =
            self.preempt_reservation(h, priority, ttl_ticks)?;
        let mut requeued = None;
        if let (Some(old), Some((cap_token, (old_prio, deadline)))) =
            (preempted, captured) {
            if old == cap_token {
                let remaining = if deadline == u64::MAX {
                    None
                } else {
                    Some(deadline.saturating_sub(self.tick))
                };
                requeued = Some(
                    self.reserve_waiter(h, old_prio, remaining)?);
            }
        }
        Ok((token, preempted, requeued))
    }
}

impl ManagedRegion {
    /// phase6 分级排空调参入口: 阈值校验失败 BadThreshold
    /// 具名拒且不排空不改状态; 默认阈值与 phase5
    /// pressure_drain_graded 逐数一致 (单测对拍)。
    pub fn pressure_drain_graded_tuned(&mut self,
                                       thresholds: GradedThresholds)
        -> MemResult<GradedPressureReport> {
        thresholds.validate()?;
        let frag = self.freelist.external_fragmentation();
        let free_permille = if frag.region > 0 {
            frag.free_bytes * 1000 / frag.region
        } else { 0 };
        let mut level = if free_permille >= thresholds.level1_below {
            0
        } else if free_permille >= thresholds.level2_below {
            1
        } else if free_permille >= thresholds.level3_below {
            2
        } else {
            3
        };
        if level > 0 && level < 3
            && frag.frag_permille >= thresholds.frag_bump_permille {
            level += 1;
        }
        let n = frag.deferred_count;
        let limit = match level {
            0 => 0,
            1 => n.div_ceil(4),
            2 => n.div_ceil(2),
            _ => n,
        };
        let (mut drained_count, mut drained_bytes) = (0u64, 0u64);
        if limit > 0 {
            let (c, b) = self.drain_sync_limit(limit);
            drained_count = c;
            drained_bytes = b;
            if c > 0 {
                self.pressure_drains += 1;
            }
        }
        Ok(GradedPressureReport {
            level,
            drained_count,
            drained_bytes,
            free_permille,
            frag_permille: frag.frag_permille,
            deferred_left: self.freelist
                .external_fragmentation().deferred_count,
        })
    }

    /// arena 成员校验: arena 未知 ArenaUnknown, 句柄非成员
    /// UnknownHandle, 均具名拒不半登记。
    fn arena_member(&self, arena: u32, h: Handle) -> MemResult<()> {
        let members = self.managed_arenas.get(&arena)
            .ok_or(MemError::ArenaUnknown)?;
        if members.contains(&h) {
            Ok(())
        } else {
            Err(MemError::UnknownHandle)
        }
    }

    /// phase6 arena 成员共享借用面: 成员校验后走句柄账借用,
    /// 借用存活期 arena 批量归还/realloc 被挡 (冲突同源)。
    pub fn arena_borrow_shared(&mut self, arena: u32, h: Handle)
        -> MemResult<u64> {
        self.arena_member(arena, h)?;
        self.manager.borrow_shared(h)
    }

    /// phase6 arena 成员可变借用面 (一写独占, 同句柄账口径)。
    pub fn arena_borrow_mut(&mut self, arena: u32, h: Handle)
        -> MemResult<u64> {
        self.arena_member(arena, h)?;
        self.manager.borrow_mut(h)
    }

    /// phase6 arena 成员借出面: checkout 独占借出, 归还走
    /// manager.return_checkout (双重归还具名沿 phase2)。
    pub fn arena_checkout_managed(&mut self, arena: u32, h: Handle)
        -> MemResult<u64> {
        self.arena_member(arena, h)?;
        self.manager.checkout(h)
    }

    /// phase6 arena 成员 realloc 双账联动: 新占用装得进旧块
    /// 时偏移不变 (内部浪费如实保留); 超旧块时先偏移账分配
    /// 新块 (装不下 OverCap 且双账不改状态), 再句柄账
    /// realloc (失败回滚新块), 最后归还旧块合并。借用/借出/
    /// 预留存活 BorrowConflict, Pin 增长 Pinned, 延迟归还
    /// 成员 DeferredPending。回报 (新偏移, 旧占用, 新占用),
    /// 数据保 min(旧,新) 沿 manager.realloc 口径, 写/读/删保留。
    pub fn arena_realloc_managed(&mut self, arena: u32, h: Handle,
                                 new_size: u64)
        -> MemResult<(u64, u64, u64)> {
        self.arena_member(arena, h)?;
        if self.deferred_handles.contains(&h) {
            return Err(MemError::DeferredPending);
        }
        let off = self.offsets.get(&h).copied()
            .ok_or(MemError::UnknownHandle)?;
        let detail = self.manager.conflict_detail(h)?;
        if !detail.exclusive_ready {
            return Err(MemError::BorrowConflict);
        }
        let (align, old_size) = {
            let a = self.manager.slot(h)?;
            (a.spec.align, a.spec.size)
        };
        if new_size > old_size && self.manager.is_pinned(h) {
            return Err(MemError::Pinned);
        }
        let _ = layout(new_size, align)?;
        let need = align_up(size_class(new_size)?, align)?;
        let old_occupied = self.freelist.live.get(&off).copied()
            .ok_or(MemError::BadFree)?;
        if need <= old_occupied {
            self.manager.realloc(h, new_size)?;
            return Ok((off, old_occupied, old_occupied));
        }
        let new_off = self.freelist.fl_alloc(new_size, align)?;
        if let Err(e) = self.manager.realloc(h, new_size) {
            let _ = self.freelist.fl_free(new_off);
            return Err(e);
        }
        self.offsets.insert(h, new_off);
        let _ = self.freelist.fl_free(off);
        let new_occupied = self.freelist.live.get(&new_off).copied()
            .unwrap_or(need);
        Ok((new_off, old_occupied, new_occupied))
    }
}


// ---- phase7: memsz 采样告警 / 等待背压公平抢占链 /
// ---- arena defer 压力联动与原地增长 ----

/// phase7 memsz 漂移告警分级纯计算: drift_permille =
/// |observed-expected|*1000/expected; 0=一致, 1=漂移未超
/// warn_permille, 2=超 warn 或观测界外 (非 2 的幂/越
/// 256MiB..1GiB)。warn_permille>1000 BadThreshold 具名,
/// need 超上限 OverCap 沿 memsz_observe 口径。接线评估面,
/// 只回报不改账, 未接解释器 memsz 热路径不冒充已消费。
pub fn memsz_alarm_level(need: u64, observed: u64,
                         warn_permille: u64)
    -> MemResult<(u64, u64)> {
    if warn_permille > 1000 {
        return Err(MemError::BadThreshold);
    }
    let r = memsz_observe(need, observed)?;
    let permille = r.drift.unsigned_abs() * 1000
        / r.expected_committed;
    let level = if !r.in_bounds {
        2
    } else if permille == 0 {
        0
    } else if permille <= warn_permille {
        1
    } else {
        2
    };
    Ok((level, permille))
}

/// phase7 memsz 采样报告: 单次采样告警级 + 采样账累计面
/// (样本数/告警数/最大漂移 permille/连续漂移 streak)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemszSampleReport {
    pub level: u64,
    pub drift_permille: u64,
    pub samples: u64,
    pub alarms: u64,
    pub max_drift_permille: u64,
    pub drift_streak: u64,
}

/// phase7 memsz 观测采样账: 解释器 memsz 观测采样点的记账
/// 面 (采样点接线待统筹, 本账只累计不改 guest 提交档);
/// 坏阈值构造即 BadThreshold 具名, 不半登记。
pub struct MemszSampler {
    warn_permille: u64,
    samples: u64,
    alarms: u64,
    max_drift_permille: u64,
    drift_streak: u64,
}

impl MemszSampler {
    pub fn new(warn_permille: u64) -> MemResult<Self> {
        if warn_permille > 1000 {
            return Err(MemError::BadThreshold);
        }
        Ok(MemszSampler {
            warn_permille,
            samples: 0,
            alarms: 0,
            max_drift_permille: 0,
            drift_streak: 0,
        })
    }

    /// 采样一次: 超上限 need OverCap 且不计样本不改账;
    /// level2 计告警, 漂移非零 streak 累加、一致清零。
    pub fn sample(&mut self, need: u64, observed: u64)
        -> MemResult<MemszSampleReport> {
        let (level, permille) =
            memsz_alarm_level(need, observed, self.warn_permille)?;
        self.samples += 1;
        if level == 2 {
            self.alarms += 1;
        }
        if permille > self.max_drift_permille {
            self.max_drift_permille = permille;
        }
        if permille > 0 {
            self.drift_streak += 1;
        } else {
            self.drift_streak = 0;
        }
        Ok(MemszSampleReport {
            level,
            drift_permille: permille,
            samples: self.samples,
            alarms: self.alarms,
            max_drift_permille: self.max_drift_permille,
            drift_streak: self.drift_streak,
        })
    }
}

/// phase7 C ABI: memsz 漂移告警分级。0 成功 / -1 NULL /
/// -2 坏阈值 / -3 超上限。
///
/// # Safety
/// 两个 out 指针须为可写指针或 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_mem_memsz_alarm(
    need: u64, observed: u64, warn_permille: u64,
    out_level: *mut u64, out_permille: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_level.is_null() || out_permille.is_null() {
            return -1;
        }
        match memsz_alarm_level(need, observed, warn_permille) {
            Ok((level, permille)) => {
                *out_level = level;
                *out_permille = permille;
                0
            }
            Err(MemError::BadThreshold) => -2,
            Err(_) => -3,
        }
    })
    .unwrap_or(-9)
}

/// phase7 分级排空等级纯计算: 与 pressure_drain_graded_tuned
/// 同口径抽出 (空闲率档 + 碎片升一级上限 3), 调参联动账
/// 与真排空共用一口径不两处各算。坏阈值 BadThreshold。
pub fn graded_level_for(free_permille: u64, frag_permille: u64,
                        thresholds: GradedThresholds)
    -> MemResult<u64> {
    thresholds.validate()?;
    let mut level = if free_permille >= thresholds.level1_below {
        0
    } else if free_permille >= thresholds.level2_below {
        1
    } else if free_permille >= thresholds.level3_below {
        2
    } else {
        3
    };
    if level > 0 && level < 3
        && frag_permille >= thresholds.frag_bump_permille {
        level += 1;
    }
    Ok(level)
}

/// phase7 压力调参建议账: 给定压力报告与现阈值, 回报
/// (现等级, 建议动作码): 0=维持, 1=排空后仍有延迟且
/// level<3 建议下调 level1_below 更早排, 2=level3 全排
/// 仍剩延迟建议扩 region/查延迟来源不冒充调参可解,
/// 3=无延迟且 level>0 建议上调阈值减少空转排空。
/// 只回报建议不自动改阈值 (调参定版归统筹)。
pub fn pressure_tuning_advice(report: GradedPressureReport,
                              thresholds: GradedThresholds)
    -> MemResult<(u64, u64)> {
    let level = graded_level_for(report.free_permille,
                                 report.frag_permille,
                                 thresholds)?;
    let advice = if report.deferred_left > 0 && level == 3 {
        2
    } else if report.deferred_left > 0 && level > 0 {
        1
    } else if report.deferred_left == 0 && level > 0
        && report.drained_count == 0 {
        3
    } else {
        0
    };
    Ok((level, advice))
}

/// phase7 等待队列公平性报告: 长跑账面 (等待件数/最久
/// 等待 tick/有效优先级跨度/老化已生效件数/过期未回收
/// 件数), 只回报不改队列。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaiterFairnessReport {
    pub waiters: u64,
    pub max_wait_ticks: u64,
    pub effective_min: u64,
    pub effective_max: u64,
    pub aged_count: u64,
    pub expired_pending: u64,
}

impl MemManager {
    /// phase7 等待队列上限背压入口: 句柄被挡须入队且队列
    /// 已达 cap 时 QueueFull 具名拒不半登记 (背压面);
    /// 句柄空闲可直接授予时不受 cap 挡 (不入队)。cap=0
    /// 即只许直授。旧 reserve_waiter 入口行为不变。
    pub fn reserve_waiter_capped(&mut self, h: Handle,
                                 priority: u64,
                                 ttl_ticks: Option<u64>,
                                 cap: u64) -> MemResult<u64> {
        let a = self.slot(h)?;
        let blocked = a.mut_borrow || self.reserved(h)
            || self.checkouts.values().any(|x| *x == h);
        if blocked
            && self.reservation_waiters.len() as u64 >= cap {
            return Err(MemError::QueueFull);
        }
        self.reserve_waiter(h, priority, ttl_ticks)
    }

    /// phase7 等待队列公平性长跑账: 老化生效 = 有效优先级
    /// 高于基础优先级; 过期未回收如实计数不冒充已回收
    /// (回收走 advance_tick_unified/promote_waiters)。
    pub fn waiter_fairness_report(&self) -> WaiterFairnessReport {
        let mut r = WaiterFairnessReport {
            waiters: self.reservation_waiters.len() as u64,
            max_wait_ticks: 0,
            effective_min: 0,
            effective_max: 0,
            aged_count: 0,
            expired_pending: 0,
        };
        for (_, _, prio, deadline, enq) in
            &self.reservation_waiters {
            let wait = self.tick.saturating_sub(*enq);
            if wait > r.max_wait_ticks {
                r.max_wait_ticks = wait;
            }
            let eff = self.waiter_effective(*prio, *enq);
            if eff > *prio {
                r.aged_count += 1;
            }
            if r.effective_min == 0 || eff < r.effective_min {
                r.effective_min = eff;
            }
            if eff > r.effective_max {
                r.effective_max = eff;
            }
            if *deadline <= self.tick {
                r.expired_pending += 1;
            }
        }
        r
    }

    /// phase7 抢占链序报告: 句柄现存预留 (kind=0) 与其
    /// 等待者 (kind=1, 公平序) 一链回报
    /// (token, kind, 有效优先级, deadline), 连续抢占
    /// 入队序可核; 无预留无等待回空链不冒充。
    pub fn reservation_chain(&self, h: Handle)
        -> Vec<(u64, u64, u64, u64)> {
        let mut chain = Vec::new();
        if let Some((t, _)) = self.reservations.iter()
            .find(|(_, x)| **x == h) {
            let (prio, deadline) = self.reservation_meta
                .get(t).copied().unwrap_or((0, u64::MAX));
            chain.push((*t, 0, prio, deadline));
        }
        for (t, wh, eff, deadline) in self.waiter_queue() {
            if wh == h {
                chain.push((t, 1, eff, deadline));
            }
        }
        chain
    }
}

impl FreeList {
    /// phase7 原地增长可行面: live 块后相邻空闲块与旧占用
    /// 合计装得下 need 时真 (不改状态)。
    pub fn fl_can_grow_in_place(&self, offset: u64,
                                need: u64) -> bool {
        match self.live.get(&offset) {
            Some(&old) => {
                if need <= old {
                    return true;
                }
                if self.deferred.contains(&offset) {
                    return false;
                }
                self.free_blocks.get(&(offset + old))
                    .map(|sz| old + sz >= need)
                    .unwrap_or(false)
            }
            None => false,
        }
    }

    /// phase7 原地增长: 吞相邻空闲块扩 live 占用, 余量
    /// >=16 分裂回空闲表、<16 整段吞入占用如实记账;
    /// 装不下/未知/延迟中回 None 且不改状态。回报新占用。
    pub fn fl_grow_in_place(&mut self, offset: u64,
                            need: u64) -> Option<u64> {
        if !self.fl_can_grow_in_place(offset, need) {
            return None;
        }
        let old = *self.live.get(&offset)?;
        if need <= old {
            return Some(old);
        }
        let avail = self.free_blocks.remove(&(offset + old))?;
        let consumed = need - old;
        let remainder = avail - consumed;
        let occupied = if remainder >= 16 {
            self.free_blocks.insert(offset + need, remainder);
            self.split_count += 1;
            need
        } else {
            old + avail
        };
        self.live.insert(offset, occupied);
        Some(occupied)
    }
}

/// phase7 arena 压力联动报告: 分级排空报告 + arena 成员
/// 面 (成员数/仍延迟成员数), 排空为 region 全局 FIFO
/// 如实回报不冒充只排本 arena。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaPressureReport {
    pub graded: GradedPressureReport,
    pub arena_members: u64,
    pub arena_deferred_left: u64,
}

impl ManagedRegion {
    /// phase7 arena 成员延迟归还面: 成员校验后走
    /// defer_return 双账联动 (借用/借出/预留挡沿用)。
    pub fn arena_defer_return(&mut self, arena: u32,
                              h: Handle) -> MemResult<()> {
        self.arena_member(arena, h)?;
        self.defer_return(h)
    }

    /// phase7 arena 压力排空联动: arena 未知/坏阈值先具名
    /// 拒不排空; 排空后回报本 arena 仍延迟成员数。
    pub fn arena_pressure_drain(&mut self, arena: u32,
                                thresholds: GradedThresholds)
        -> MemResult<ArenaPressureReport> {
        let members = self.managed_arenas.get(&arena).cloned()
            .ok_or(MemError::ArenaUnknown)?;
        let graded =
            self.pressure_drain_graded_tuned(thresholds)?;
        let deferred_left = members.iter()
            .filter(|h| self.deferred_handles.contains(h))
            .count() as u64;
        Ok(ArenaPressureReport {
            graded,
            arena_members: members.len() as u64,
            arena_deferred_left: deferred_left,
        })
    }

    /// phase7 arena 成员 realloc 原地增长面: 相邻空闲够时
    /// 偏移不变扩块 (回报 moved=false), 不够时沿 phase6
    /// arena_realloc_managed 搬移 (moved=true 如实回报不
    /// 冒充原地)。借用/借出/预留/Pin/延迟挡沿 phase6。
    /// 回报 (新偏移, 旧占用, 新占用, 是否搬移)。
    pub fn arena_realloc_in_place(&mut self, arena: u32,
                                  h: Handle, new_size: u64)
        -> MemResult<(u64, u64, u64, bool)> {
        self.arena_member(arena, h)?;
        if self.deferred_handles.contains(&h) {
            return Err(MemError::DeferredPending);
        }
        let off = self.offsets.get(&h).copied()
            .ok_or(MemError::UnknownHandle)?;
        let detail = self.manager.conflict_detail(h)?;
        if !detail.exclusive_ready {
            return Err(MemError::BorrowConflict);
        }
        let (align, old_size) = {
            let a = self.manager.slot(h)?;
            (a.spec.align, a.spec.size)
        };
        if new_size > old_size && self.manager.is_pinned(h) {
            return Err(MemError::Pinned);
        }
        let _ = layout(new_size, align)?;
        let need = align_up(size_class(new_size)?, align)?;
        let old_occupied = self.freelist.live.get(&off).copied()
            .ok_or(MemError::BadFree)?;
        if need > old_occupied
            && self.freelist.fl_can_grow_in_place(off, need) {
            self.manager.realloc(h, new_size)?;
            let new_occupied = self.freelist
                .fl_grow_in_place(off, need)
                .unwrap_or(old_occupied);
            return Ok((off, old_occupied, new_occupied, false));
        }
        let (new_off, old_occ, new_occ) =
            self.arena_realloc_managed(arena, h, new_size)?;
        Ok((new_off, old_occ, new_occ, new_off != off))
    }
}


// ---- phase8: memsz 去抖/采样周期与调参应用评估 /
// ---- 满队抢占去向与多句柄公平账 / 延迟邻块增长与 arena 分账 ----

/// phase8 memsz 告警去抖判定纯计算: level2 连续 streak 达
/// confirm 才确认告警 (未达计 suppressed 抑制), level<2 清
/// streak。confirm=0 或 level>2 BadThreshold 具名。回报
/// (新 streak, 是否确认, 是否抑制)。采样点接线评估面,
/// 只判定不改 guest 提交档, 未接解释器热路径不冒充已消费。
pub fn memsz_debounce_decide(level: u64, streak_before: u64,
                             confirm: u64)
    -> MemResult<(u64, bool, bool)> {
    if confirm == 0 || level > 2 {
        return Err(MemError::BadThreshold);
    }
    if level < 2 {
        return Ok((0, false, false));
    }
    let streak = streak_before.saturating_add(1);
    if streak >= confirm {
        Ok((streak, true, false))
    } else {
        Ok((streak, false, true))
    }
}

/// phase8 memsz 去抖采样报告: 底层采样账面 + 去抖面
/// (当前 level2 streak/累计确认告警/累计抑制)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemszDebounceReport {
    pub sample: MemszSampleReport,
    pub level2_streak: u64,
    pub confirmed_alarms: u64,
    pub suppressed_alarms: u64,
}

/// phase8 memsz 去抖采样账: 包 phase7 MemszSampler, level2
/// 连续 confirm 次才确认一次告警 (确认后 streak 保留,
/// 后续 level2 不重复确认直至 level<2 清零再攒), 未达
/// 确认数的 level2 计抑制如实回报不冒充无漂移。采样周期
/// 门 sample_if_due 为解释器采样点接线评估面 (逻辑 tick)。
pub struct MemszDebouncedSampler {
    inner: MemszSampler,
    confirm: u64,
    level2_streak: u64,
    confirmed_alarms: u64,
    suppressed_alarms: u64,
    last_sample_tick: Option<u64>,
}

impl MemszDebouncedSampler {
    pub fn new(warn_permille: u64, confirm: u64)
        -> MemResult<Self> {
        if confirm == 0 {
            return Err(MemError::BadThreshold);
        }
        Ok(MemszDebouncedSampler {
            inner: MemszSampler::new(warn_permille)?,
            confirm,
            level2_streak: 0,
            confirmed_alarms: 0,
            suppressed_alarms: 0,
            last_sample_tick: None,
        })
    }

    /// 采样一次并去抖: need 超上限 OverCap 且去抖账不改
    /// (底层采样账沿 phase7 不计样本)。
    pub fn sample(&mut self, need: u64, observed: u64)
        -> MemResult<MemszDebounceReport> {
        let sample = self.inner.sample(need, observed)?;
        let (streak, confirmed, suppressed) =
            memsz_debounce_decide(sample.level,
                                  self.level2_streak,
                                  self.confirm)?;
        // 确认只在恰达 confirm 那次计, streak 超过后不重复确认。
        if confirmed && streak == self.confirm {
            self.confirmed_alarms += 1;
        }
        if suppressed {
            self.suppressed_alarms += 1;
        }
        self.level2_streak = streak;
        Ok(MemszDebounceReport {
            sample,
            level2_streak: self.level2_streak,
            confirmed_alarms: self.confirmed_alarms,
            suppressed_alarms: self.suppressed_alarms,
        })
    }

    /// phase8 采样周期门: 首次或 tick >= 上次+period 才采样
    /// 并回报 Some, 未到期回报 None 且不采样不改账;
    /// period=0 BadThreshold 具名。采样失败 (OverCap) 不更新
    /// 上次 tick, 下个到期点可重试不冒充已采样。
    pub fn sample_if_due(&mut self, tick: u64, period: u64,
                         need: u64, observed: u64)
        -> MemResult<Option<MemszDebounceReport>> {
        if period == 0 {
            return Err(MemError::BadThreshold);
        }
        if let Some(last) = self.last_sample_tick {
            if tick < last.saturating_add(period) {
                return Ok(None);
            }
        }
        let report = self.sample(need, observed)?;
        self.last_sample_tick = Some(tick);
        Ok(Some(report))
    }
}

/// phase8 C ABI: memsz 告警去抖判定。0 成功 / -1 NULL /
/// -2 坏阈值 (confirm=0 或 level>2)。
///
/// # Safety
/// 三个 out 指针须为可写指针或 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_mem_memsz_debounce(
    level: u64, streak_before: u64, confirm: u64,
    out_streak: *mut u64, out_confirmed: *mut u64,
    out_suppressed: *mut u64) -> i32 {
    std::panic::catch_unwind(|| {
        if out_streak.is_null() || out_confirmed.is_null()
            || out_suppressed.is_null() {
            return -1;
        }
        match memsz_debounce_decide(level, streak_before,
                                    confirm) {
            Ok((streak, confirmed, suppressed)) => {
                *out_streak = streak;
                *out_confirmed = confirmed as u64;
                *out_suppressed = suppressed as u64;
                0
            }
            Err(_) => -2,
        }
    })
    .unwrap_or(-9)
}

/// phase8 调参建议有界应用评估: 把 phase7 建议码落为新阈值
/// 纯计算 (不改任何全局/region 状态, 应用与否归统筹)。
/// advice=1 下调 level1_below 一步 step (更早排, 下限
/// level2_below+1 不越序), advice=3 上调一步 (上限 1000),
/// advice=0/2 原样回报 applied=false (2 为扩 region 面
/// 不冒充调参可解)。step=0 或 advice>3 或现阈值坏
/// BadThreshold; 已贴界无可调时 applied=false 如实。
pub fn pressure_tuning_apply_advice(thresholds: GradedThresholds,
                                    advice: u64, step: u64)
    -> MemResult<(GradedThresholds, bool)> {
    thresholds.validate()?;
    if step == 0 || advice > 3 {
        return Err(MemError::BadThreshold);
    }
    let mut next = thresholds;
    match advice {
        1 => {
            let floor = thresholds.level2_below + 1;
            next.level1_below = thresholds.level1_below
                .saturating_sub(step).max(floor);
        }
        3 => {
            next.level1_below = thresholds.level1_below
                .saturating_add(step).min(1000);
        }
        _ => return Ok((thresholds, false)),
    }
    next.validate()?;
    Ok((next, next != thresholds))
}

impl MemManager {
    /// phase8 满队抢占被抢占者去向: cap 为等待队列上限。
    /// 抢占可成立时照常抢占授予新预留; 被抢占者入队受 cap
    /// 约束——队列未满入队回报 Some(等待 token), 已满不入队
    /// 回报 requeue_blocked=true 点名去向 (不静默丢弃冒充
    /// 已入队, 旧 token 仍 StaleBorrow)。抢占不成立时沿
    /// reserve_waiter_capped: 被挡且满队 QueueFull 具名拒
    /// 不半登记, 空闲直授不受 cap 挡。回报
    /// (新/等待 token, 被抢占 token, 入队 token, 入队被挡)。
    pub fn preempt_reservation_requeue_capped(
        &mut self, h: Handle, priority: u64,
        ttl_ticks: Option<u64>, cap: u64)
        -> MemResult<(u64, Option<u64>, Option<u64>, bool)> {
        let captured = self.reservations.iter()
            .find(|(_, x)| **x == h)
            .map(|(t, _)| (*t, self.reservation_meta.get(t)
                .copied().unwrap_or((0, u64::MAX))));
        let can_preempt = match &captured {
            Some((_, (old_prio, _))) => {
                let a = self.slot(h)?;
                priority > *old_prio && !a.mut_borrow
                    && !self.checkouts.values().any(|x| *x == h)
            }
            None => false,
        };
        if !can_preempt {
            let token = self.reserve_waiter_capped(
                h, priority, ttl_ticks, cap)?;
            return Ok((token, None, None, false));
        }
        let (cap_token, (old_prio, deadline)) = captured.unwrap();
        let (token, preempted) =
            self.preempt_reservation(h, priority, ttl_ticks)?;
        debug_assert_eq!(preempted, Some(cap_token));
        if self.reservation_waiters.len() as u64 >= cap {
            return Ok((token, preempted, None, true));
        }
        let remaining = if deadline == u64::MAX {
            None
        } else {
            Some(deadline.saturating_sub(self.tick))
        };
        let requeued =
            self.reserve_waiter(h, old_prio, remaining)?;
        Ok((token, preempted, Some(requeued), false))
    }

    /// phase8 多句柄公平性分账: 按句柄拆 phase7 公平账
    /// (等待件数/最久等待/有效优先级跨度/老化/过期未回收),
    /// 句柄升序回报, 各句柄件数和与全局账对账; 无等待回
    /// 空表不冒充。只回报不改队列。
    pub fn waiter_fairness_by_handle(&self)
        -> Vec<(Handle, WaiterFairnessReport)> {
        let mut handles: Vec<Handle> = Vec::new();
        for (_, h, _, _, _) in &self.reservation_waiters {
            if !handles.contains(h) {
                handles.push(*h);
            }
        }
        handles.sort();
        handles.iter().map(|h| {
            let mut r = WaiterFairnessReport {
                waiters: 0,
                max_wait_ticks: 0,
                effective_min: 0,
                effective_max: 0,
                aged_count: 0,
                expired_pending: 0,
            };
            for (_, wh, prio, deadline, enq) in
                &self.reservation_waiters {
                if wh != h {
                    continue;
                }
                r.waiters += 1;
                let wait = self.tick.saturating_sub(*enq);
                if wait > r.max_wait_ticks {
                    r.max_wait_ticks = wait;
                }
                let eff = self.waiter_effective(*prio, *enq);
                if eff > *prio {
                    r.aged_count += 1;
                }
                if r.effective_min == 0 || eff < r.effective_min {
                    r.effective_min = eff;
                }
                if eff > r.effective_max {
                    r.effective_max = eff;
                }
                if *deadline <= self.tick {
                    r.expired_pending += 1;
                }
            }
            (*h, r)
        }).collect()
    }
}

impl FreeList {
    /// phase8 延迟邻块定位: live 块后相邻块为延迟归还登记
    /// 中的 live 块时回报其偏移 (排空后可合并供原地增长),
    /// 相邻为空闲/活块未延迟/未知偏移回 None 不改状态。
    pub fn fl_deferred_neighbor(&self, offset: u64)
        -> Option<u64> {
        let old = self.live.get(&offset)?;
        let neighbor = offset + old;
        if self.live.contains_key(&neighbor)
            && self.deferred.contains(&neighbor) {
            Some(neighbor)
        } else {
            None
        }
    }
}

/// phase8 arena 批量 defer 分账报告: 成员数/本轮新延迟/
/// 已延迟/被借用等挡/已释放跳过, 五面分账不冒充整批成功。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaDeferAllReport {
    pub members: u64,
    pub deferred_now: u64,
    pub already_deferred: u64,
    pub blocked: u64,
    pub skipped: u64,
}

/// phase8 arena pressure 分账报告: phase7 arena 压力报告 +
/// 非本 arena 仍延迟件数与总延迟件数 (排空为 region 全局
/// FIFO, 分账点名排的谁剩的谁不冒充只排本 arena)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaPressureSplitReport {
    pub arena: ArenaPressureReport,
    pub other_deferred_left: u64,
    pub total_deferred_left: u64,
}

impl ManagedRegion {
    /// phase8 定向排空单个延迟偏移并同步句柄账 (邻块增长
    /// 面): 只动该偏移, FIFO 其余延迟登记原样保留。
    fn drain_deferred_offset(&mut self, offset: u64) -> bool {
        if let Some(pos) = self.freelist.deferred.iter()
            .position(|o| *o == offset) {
            self.freelist.deferred.remove(pos);
            if let Some(sz) = self.freelist.live.remove(&offset) {
                self.freelist.ever_freed.insert(offset);
                self.freelist.insert_free(offset, sz);
                if let Some(h) = self.offsets.iter()
                    .find(|(_, o)| **o == offset)
                    .map(|(h, _)| *h) {
                    self.deferred_handles.remove(&h);
                    self.offsets.remove(&h);
                    self.drained_handles.insert(h);
                }
                return true;
            }
        }
        false
    }

    /// phase8 延迟邻块排空后原地增长: 成员/延迟/借用/Pin/
    /// 布局校验先行 (失败不排空邻块不半改状态), 相邻延迟
    /// 块定向排空合并后再走 phase7 原地增长 (够则偏移不变
    /// moved=false, 仍不够沿搬移 moved=true 如实)。回报
    /// (新偏移, 旧占用, 新占用, 是否搬移, 是否排空邻块)。
    pub fn arena_realloc_after_deferred_neighbor(
        &mut self, arena: u32, h: Handle, new_size: u64)
        -> MemResult<(u64, u64, u64, bool, bool)> {
        self.arena_member(arena, h)?;
        if self.deferred_handles.contains(&h) {
            return Err(MemError::DeferredPending);
        }
        let off = self.offsets.get(&h).copied()
            .ok_or(MemError::UnknownHandle)?;
        let detail = self.manager.conflict_detail(h)?;
        if !detail.exclusive_ready {
            return Err(MemError::BorrowConflict);
        }
        let (align, old_size) = {
            let a = self.manager.slot(h)?;
            (a.spec.align, a.spec.size)
        };
        if new_size > old_size && self.manager.is_pinned(h) {
            return Err(MemError::Pinned);
        }
        let _ = layout(new_size, align)?;
        let need = align_up(size_class(new_size)?, align)?;
        // 只在排空后原地装得下时才排空邻块; 装不下不排空,
        // 沿搬移/OverCap 面且邻块延迟登记原样保留不半改。
        let old_occupied = self.freelist.live.get(&off).copied()
            .ok_or(MemError::BadFree)?;
        let drained = match self.freelist.fl_deferred_neighbor(off) {
            Some(neighbor) => {
                let neighbor_sz = self.freelist.live
                    .get(&neighbor).copied().unwrap_or(0);
                let tail_free = self.freelist.free_blocks
                    .get(&(neighbor + neighbor_sz))
                    .copied().unwrap_or(0);
                if need > old_occupied
                    && old_occupied + neighbor_sz + tail_free
                        >= need {
                    self.drain_deferred_offset(neighbor)
                } else {
                    false
                }
            }
            None => false,
        };
        let (new_off, old_occ, new_occ, moved) =
            self.arena_realloc_in_place(arena, h, new_size)?;
        Ok((new_off, old_occ, new_occ, moved, drained))
    }

    /// phase8 arena 成员批量 defer 分账: 逐成员尝试延迟
    /// 归还, 新延迟/已延迟/被挡 (借用借出预留)/已释放跳过
    /// 分账回报, 单成员被挡不整批拒也不冒充整批成功;
    /// arena 未知 ArenaUnknown 具名拒。
    pub fn arena_defer_all(&mut self, arena: u32)
        -> MemResult<ArenaDeferAllReport> {
        let members = self.managed_arenas.get(&arena).cloned()
            .ok_or(MemError::ArenaUnknown)?;
        let mut r = ArenaDeferAllReport {
            members: members.len() as u64,
            deferred_now: 0,
            already_deferred: 0,
            blocked: 0,
            skipped: 0,
        };
        for h in members {
            if self.deferred_handles.contains(&h) {
                r.already_deferred += 1;
            } else if !self.offsets.contains_key(&h) {
                r.skipped += 1;
            } else {
                match self.defer_return(h) {
                    Ok(()) => r.deferred_now += 1,
                    Err(_) => r.blocked += 1,
                }
            }
        }
        Ok(r)
    }

    /// phase8 arena pressure 分账: 沿 phase7 arena 压力排空
    /// (未知/坏阈值先拒不排空), 排空后总延迟与非本 arena
    /// 延迟分账回报, 三面之和对账 (arena 剩 + 其他剩 = 总剩)。
    pub fn arena_pressure_split(&mut self, arena: u32,
                                thresholds: GradedThresholds)
        -> MemResult<ArenaPressureSplitReport> {
        let arena_report =
            self.arena_pressure_drain(arena, thresholds)?;
        let total = self.freelist
            .external_fragmentation().deferred_count;
        Ok(ArenaPressureSplitReport {
            other_deferred_left: total
                .saturating_sub(arena_report.arena_deferred_left),
            total_deferred_left: total,
            arena: arena_report,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_up_basic() {
        assert_eq!(align_up(0, 16), Ok(0));
        assert_eq!(align_up(1, 16), Ok(16));
        assert_eq!(align_up(17, 16), Ok(32));
        assert_eq!(align_up(4096, 4096), Ok(4096));
    }

    #[test]
    fn align_up_bad() {
        assert_eq!(align_up(8, 0), Err(MemError::BadAlign));
        assert_eq!(align_up(8, 3), Err(MemError::BadAlign));
        assert_eq!(align_up(8, 8192), Err(MemError::BadAlign));
    }

    #[test]
    fn align_up_overflow() {
        assert_eq!(align_up(u64::MAX, 16), Err(MemError::Overflow));
    }

    #[test]
    fn layout_padded() {
        let l = layout(24, 8).unwrap();
        assert_eq!((l.size, l.align, l.padded), (24, 8, 24));
        assert_eq!(layout(25, 8).unwrap().padded, 32);
        assert_eq!(layout(u64::MAX, 8), Err(MemError::Overflow));
    }

    #[test]
    fn array_layout_stride() {
        // elem 24/8 stride 24, 10 个 = 240
        assert_eq!(array_layout(24, 8, 10).unwrap().padded, 240);
        // elem 25/8 stride 32, 4 个 = 128
        assert_eq!(array_layout(25, 8, 4).unwrap().padded, 128);
        assert_eq!(array_layout(8, 8, u64::MAX), Err(MemError::Overflow));
    }

    #[test]
    fn struct_layout_offsets_padding() {
        // u8, u64, u16 -> offsets 0,8,16 total 24 padding 7+6=13? 尾填充 24-18=6, 头 7
        let (off, total, pad) = struct_layout(&[(1, 1), (8, 8), (2, 2)]).unwrap();
        assert_eq!(off, vec![0, 8, 16]);
        assert_eq!(total.padded, 24);
        assert_eq!(total.align, 8);
        assert_eq!(pad, 13);
    }

    #[test]
    fn struct_layout_empty_and_bad() {
        let (off, total, pad) = struct_layout(&[]).unwrap();
        assert!(off.is_empty() && total.padded == 0 && pad == 0);
        assert_eq!(struct_layout(&[(8, 3)]), Err(MemError::BadAlign));
    }

    #[test]
    fn budget_bounds_and_grow() {
        let mut b = DynamicBudget::new();
        assert_eq!(b.committed, MIN_COMMIT);
        b.charge(MIN_COMMIT).unwrap();
        assert_eq!(b.committed, MIN_COMMIT);
        b.charge(1).unwrap();
        assert_eq!(b.committed, MIN_COMMIT * 2);
        assert_eq!(b.grows, 1);
        assert_eq!(b.peak_used, MIN_COMMIT + 1);
    }

    #[test]
    fn budget_over_cap_no_state_change() {
        let mut b = DynamicBudget::new();
        assert_eq!(b.charge(MAX_COMMIT + 1), Err(MemError::OverCap));
        assert_eq!((b.used, b.committed, b.grows), (0, MIN_COMMIT, 0));
        b.charge(MAX_COMMIT).unwrap();
        assert_eq!(b.committed, MAX_COMMIT);
        assert_eq!(b.headroom(), 0);
        assert_eq!(b.charge(1), Err(MemError::OverCap));
    }

    #[test]
    fn alloc_write_read_delete() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 16).unwrap();
        m.write(h, 4, b"ukernel").unwrap();
        assert_eq!(m.read(h, 4, 7).unwrap(), b"ukernel");
        assert_eq!(m.live_bytes(), 64);
        m.delete(h).unwrap();
        assert_eq!(m.live_bytes(), 0);
        assert_eq!(m.access(h, Access::Read), Err(MemError::UseAfterFree));
    }

    #[test]
    fn double_free_named() {
        let mut m = MemManager::new();
        let h = m.alloc(8, 8).unwrap();
        m.free(h).unwrap();
        assert_eq!(m.free(h), Err(MemError::DoubleFree));
    }

    #[test]
    fn stale_handle_after_slot_reuse() {
        let mut m = MemManager::new();
        let h1 = m.alloc(8, 8).unwrap();
        m.free(h1).unwrap();
        let h2 = m.alloc(8, 8).unwrap();
        assert_eq!(h1.id, h2.id);
        assert_ne!(h1.generation, h2.generation);
        assert_eq!(m.access(h1, Access::Read), Err(MemError::StaleHandle));
        assert_eq!(m.access(h2, Access::Write), Ok(()));
        assert_eq!(m.access(Handle { id: 999, generation: 1 }, Access::Read),
                   Err(MemError::UnknownHandle));
    }

    #[test]
    fn write_read_oob() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        assert_eq!(m.write(h, 15, b"ab"), Err(MemError::OutOfBounds));
        assert_eq!(m.read(h, 16, 1), Err(MemError::OutOfBounds));
        assert!(m.write(h, 14, b"ab").is_ok());
    }

    #[test]
    fn alloc_charges_padded() {
        let mut m = MemManager::new();
        let _h = m.alloc(25, 8).unwrap();
        assert_eq!(m.live_bytes(), 32);
    }

    #[test]
    fn leak_report_lists_live() {
        let mut m = MemManager::new();
        let a = m.alloc(16, 8).unwrap();
        let b = m.alloc(32, 8).unwrap();
        m.free(a).unwrap();
        let leaks = m.leak_report();
        assert_eq!(leaks.len(), 1);
        assert_eq!(leaks[0].0, b.id);
        assert_eq!(leaks[0].1, 32);
        m.free(b).unwrap();
        assert!(m.leak_report().is_empty());
    }

    #[test]
    fn borrow_shared_many_mut_exclusive() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let s1 = m.borrow_shared(h).unwrap();
        let s2 = m.borrow_shared(h).unwrap();
        assert_eq!(m.borrow_mut(h), Err(MemError::BorrowConflict));
        m.end_borrow(s1).unwrap();
        assert_eq!(m.borrow_mut(h), Err(MemError::BorrowConflict));
        m.end_borrow(s2).unwrap();
        let w = m.borrow_mut(h).unwrap();
        assert_eq!(m.borrow_shared(h), Err(MemError::BorrowConflict));
        assert_eq!(m.borrow_mut(h), Err(MemError::BorrowConflict));
        m.end_borrow(w).unwrap();
        assert!(m.borrow_shared(h).is_ok());
    }

    #[test]
    fn free_with_live_borrow_rejected() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let s = m.borrow_shared(h).unwrap();
        assert_eq!(m.free(h), Err(MemError::BorrowOutlivesOwner));
        assert_eq!(m.live_bytes(), 16);
        m.end_borrow(s).unwrap();
        assert!(m.free(h).is_ok());
    }

    #[test]
    fn scope_end_invalidates_borrows() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        m.begin_scope();
        let s = m.borrow_shared(h).unwrap();
        m.end_scope().unwrap();
        assert_eq!(m.end_borrow(s), Err(MemError::StaleBorrow));
        // 作用域借用已归还, 可变借用与释放恢复
        let w = m.borrow_mut(h).unwrap();
        m.end_borrow(w).unwrap();
        assert!(m.free(h).is_ok());
        assert_eq!(m.end_scope(), Err(MemError::StaleBorrow));
    }

    #[test]
    fn move_owner_invalidates_old() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let e1 = m.owner_epoch(h).unwrap();
        let e2 = m.move_owner(h, e1).unwrap();
        assert_eq!(e2, e1 + 1);
        assert_eq!(m.move_owner(h, e1), Err(MemError::StaleOwner));
        assert!(m.move_owner(h, e2).is_ok());
    }

    #[test]
    fn rc_weak_upgrade_and_release() {
        let mut m = MemManager::new();
        let h = m.alloc(32, 8).unwrap();
        assert_eq!(m.downgrade(h), Ok(1));
        assert_eq!(m.upgrade(h), Ok(2));
        assert_eq!(m.drop_strong(h), Ok(1));
        assert_eq!(m.live_bytes(), 32);
        assert_eq!(m.drop_strong(h), Ok(0));
        assert_eq!(m.live_bytes(), 0);
        assert_eq!(m.upgrade(h), Err(MemError::WeakDead));
        assert_eq!(m.drop_weak(h), Ok(0));
        assert_eq!(m.drop_weak(h), Err(MemError::RefUnderflow));
    }

    #[test]
    fn clone_strong_counts() {
        let mut m = MemManager::new();
        let h = m.alloc(8, 8).unwrap();
        assert_eq!(m.clone_strong(h), Ok(2));
        assert_eq!(m.clone_strong(h), Ok(3));
        assert_eq!(m.drop_strong(h), Ok(2));
    }

    #[test]
    fn selinux_allow_only() {
        let mut m = MemManager::new();
        let v1 = m.selinux_check(false);
        let v2 = m.selinux_check(true);
        assert!(v1.granted && !v1.finding);
        assert!(v2.granted && v2.finding);
        assert_eq!((m.selinux_checks, m.selinux_findings), (2, 1));
    }

    #[test]
    fn c_abi_layout_and_bounds() {
        let mut out: u64 = 0;
        assert_eq!(unsafe { uk_rust_mem_layout(25, 8, &mut out) }, 0);
        assert_eq!(out, 32);
        assert_eq!(unsafe { uk_rust_mem_layout(25, 3, &mut out) }, -2);
        assert_eq!(unsafe { uk_rust_mem_layout(25, 8, std::ptr::null_mut()) }, -1);
        let (mut lo, mut hi) = (0u64, 0u64);
        assert_eq!(uk_rust_mem_budget_bounds(&mut lo, &mut hi), 0);
        assert_eq!((lo, hi), (MIN_COMMIT, MAX_COMMIT));
        assert_eq!(uk_rust_mem_budget_bounds(std::ptr::null_mut(), &mut hi), -1);
    }

    #[test]
    fn budget_grow_doubling_steps() {
        let mut b = DynamicBudget::new();
        b.charge(MIN_COMMIT * 3).unwrap();
        assert_eq!(b.committed, MAX_COMMIT); // 256->512->1024
        assert_eq!(b.grows, 2);
        b.discharge(MIN_COMMIT * 3);
        assert_eq!(b.used, 0);
        assert_eq!(b.peak_used, MIN_COMMIT * 3);
    }

    // ---- phase2 使用/归还 ----

    #[test]
    fn checkout_return_double_return() {
        let mut m = MemManager::new();
        let h = m.alloc(32, 8).unwrap();
        let t = m.checkout(h).unwrap();
        assert_eq!(m.checkout(h), Err(MemError::BorrowConflict));
        assert_eq!(m.return_checkout(t), Ok(h));
        assert_eq!(m.return_checkout(t), Err(MemError::DoubleReturn));
        assert_eq!(m.return_checkout(999), Err(MemError::NotCheckedOut));
        assert!(m.free(h).is_ok());
    }

    #[test]
    fn write_read_checked_after_return() {
        let mut m = MemManager::new();
        let h = m.alloc(32, 8).unwrap();
        let t = m.checkout(h).unwrap();
        m.write_checked(t, 0, b"phase2").unwrap();
        assert_eq!(m.read_checked(t, 0, 6).unwrap(), b"phase2");
        m.return_checkout(t).unwrap();
        assert_eq!(m.write_checked(t, 0, b"x"),
                   Err(MemError::NotCheckedOut));
        assert_eq!(m.read_checked(t, 0, 1), Err(MemError::NotCheckedOut));
        // 归还后数据仍在, 普通读面保留
        assert_eq!(m.read(h, 0, 6).unwrap(), b"phase2");
    }

    #[test]
    fn checkout_conflicts_borrow_and_free() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let s = m.borrow_shared(h).unwrap();
        assert_eq!(m.checkout(h), Err(MemError::BorrowConflict));
        m.end_borrow(s).unwrap();
        let t = m.checkout(h).unwrap();
        assert_eq!(m.borrow_shared(h), Err(MemError::BorrowConflict));
        assert_eq!(m.free(h), Err(MemError::BorrowOutlivesOwner));
        m.return_checkout(t).unwrap();
        assert!(m.free(h).is_ok());
    }

    #[test]
    fn realloc_grow_preserve_zero_charge() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        m.write(h, 0, b"abcdefgh").unwrap();
        m.realloc(h, 40).unwrap();
        assert_eq!(m.read(h, 0, 8).unwrap(), b"abcdefgh");
        assert_eq!(m.read(h, 16, 24).unwrap(), vec![0u8; 24]);
        assert_eq!(m.live_bytes(), 40);
    }

    #[test]
    fn realloc_shrink_discharge() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        m.write(h, 0, b"keep").unwrap();
        m.realloc(h, 25).unwrap(); // padded 32
        assert_eq!(m.live_bytes(), 32);
        assert_eq!(m.read(h, 0, 4).unwrap(), b"keep");
        assert_eq!(m.read(h, 25, 1), Err(MemError::OutOfBounds));
    }

    #[test]
    fn realloc_over_cap_no_state_change() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        m.write(h, 0, b"stay").unwrap();
        assert_eq!(m.realloc(h, MAX_COMMIT + 4096),
                   Err(MemError::OverCap));
        assert_eq!(m.live_bytes(), 16);
        assert_eq!(m.read(h, 0, 4).unwrap(), b"stay");
    }

    #[test]
    fn realloc_borrowed_conflict() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let s = m.borrow_shared(h).unwrap();
        assert_eq!(m.realloc(h, 32), Err(MemError::BorrowConflict));
        m.end_borrow(s).unwrap();
        assert!(m.realloc(h, 32).is_ok());
    }

    #[test]
    fn reborrow_mut_child_suspends_parent() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let w = m.borrow_mut(h).unwrap();
        let child = m.reborrow(w, true).unwrap();
        assert_eq!(m.borrow_suspended(w), Ok(true));
        assert_eq!(m.end_borrow(w), Err(MemError::BorrowConflict));
        assert_eq!(m.reborrow(w, false), Err(MemError::BorrowConflict));
        m.end_borrow(child).unwrap();
        assert_eq!(m.borrow_suspended(w), Ok(false));
        // 共享子借用可变父, 归还后父恢复
        let sc = m.reborrow(w, false).unwrap();
        m.end_borrow(sc).unwrap();
        m.end_borrow(w).unwrap();
        assert!(m.free(h).is_ok());
    }

    #[test]
    fn reborrow_shared_cannot_upgrade() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let s = m.borrow_shared(h).unwrap();
        assert_eq!(m.reborrow(s, true), Err(MemError::BorrowConflict));
        let c = m.reborrow(s, false).unwrap();
        m.end_borrow(c).unwrap();
        m.end_borrow(s).unwrap();
        assert_eq!(m.reborrow(999, false), Err(MemError::StaleBorrow));
    }

    #[test]
    fn pin_blocks_grow_allows_shrink() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        m.pin(h).unwrap();
        assert!(m.is_pinned(h));
        assert_eq!(m.realloc(h, 128), Err(MemError::Pinned));
        assert!(m.realloc(h, 32).is_ok());
        assert_eq!(m.unpin(h), Ok(true));
        assert!(m.realloc(h, 128).is_ok());
    }

    #[test]
    fn send_sync_marks() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        assert!(m.check_send(h).is_ok() && m.check_sync(h).is_ok());
        m.mark_send_sync(h, false, true).unwrap();
        assert_eq!(m.check_send(h), Err(MemError::NotSend));
        assert!(m.check_sync(h).is_ok());
        m.mark_send_sync(h, true, false).unwrap();
        assert_eq!(m.check_sync(h), Err(MemError::NotSync));
    }

    #[test]
    fn cycle_report_two_node_and_self() {
        let mut m = MemManager::new();
        let a = m.alloc(16, 8).unwrap();
        let b = m.alloc(16, 8).unwrap();
        assert!(m.cycle_report().is_empty());
        m.link_strong(a, b).unwrap();
        assert!(m.cycle_report().is_empty());
        m.link_strong(b, a).unwrap();
        let cycles = m.cycle_report();
        assert_eq!(cycles.len(), 1);
        assert_eq!(cycles[0].len(), 2);
        let c = m.alloc(16, 8).unwrap();
        m.link_strong(c, c).unwrap();
        assert_eq!(m.cycle_report().len(), 2);
    }

    #[test]
    fn unlink_breaks_cycle_and_returns_strong() {
        let mut m = MemManager::new();
        let a = m.alloc(16, 8).unwrap();
        let b = m.alloc(16, 8).unwrap();
        m.link_strong(a, b).unwrap();
        m.link_strong(b, a).unwrap();
        assert_eq!(m.cycle_report().len(), 1);
        m.unlink_strong(b, a).unwrap();
        assert!(m.cycle_report().is_empty());
        assert_eq!(m.unlink_strong(b, a), Err(MemError::NoSuchEdge));
        // a 的出边持有 b 的 strong: 释放 a 级联归还, b 仍有自身 strong
        m.free(a).unwrap();
        assert!(m.access(b, Access::Read).is_ok());
        assert_eq!(m.drop_strong(b), Ok(0));
        assert_eq!(m.live_bytes(), 0);
    }

    #[test]
    fn arena_return_all() {
        let mut m = MemManager::new();
        let arena = m.begin_arena();
        let a = m.arena_alloc(arena, 16, 8).unwrap();
        let _b = m.arena_alloc(arena, 32, 8).unwrap();
        let c = m.arena_alloc(arena, 48, 8).unwrap();
        m.free(a).unwrap(); // 单独先归还一件
        assert_eq!(m.live_bytes(), 80);
        assert_eq!(m.arena_return_all(arena), Ok(2));
        assert_eq!(m.live_bytes(), 0);
        assert_eq!(m.access(c, Access::Read),
                   Err(MemError::UseAfterFree));
        assert_eq!(m.arena_return_all(arena),
                   Err(MemError::ArenaUnknown));
    }

    #[test]
    fn arena_conflict_no_partial_return() {
        let mut m = MemManager::new();
        let arena = m.begin_arena();
        let a = m.arena_alloc(arena, 16, 8).unwrap();
        let b = m.arena_alloc(arena, 16, 8).unwrap();
        let t = m.checkout(b).unwrap();
        assert_eq!(m.arena_return_all(arena),
                   Err(MemError::BorrowOutlivesOwner));
        assert_eq!(m.live_bytes(), 32); // 整批未归还
        m.return_checkout(t).unwrap();
        assert_eq!(m.arena_return_all(arena), Ok(2));
        assert_eq!(m.access(a, Access::Read),
                   Err(MemError::UseAfterFree));
        assert_eq!(m.arena_alloc(999, 8, 8), Err(MemError::ArenaUnknown));
    }

    #[test]
    fn fragmentation_and_size_class() {
        let mut m = MemManager::new();
        let _a = m.alloc(25, 8).unwrap(); // padded 32 waste 7
        let b = m.alloc(64, 8).unwrap();
        m.free(b).unwrap();
        let r = m.fragmentation_report();
        assert_eq!((r.live_count, r.live_size, r.live_padded), (1, 25, 32));
        assert_eq!(r.internal_waste, 7);
        assert_eq!(r.waste_permille, 218);
        assert_eq!(r.free_slots, 1);
        assert_eq!(r.largest_live, 32);
        assert_eq!(size_class(0), Ok(16));
        assert_eq!(size_class(16), Ok(16));
        assert_eq!(size_class(17), Ok(32));
        assert_eq!(size_class(1000), Ok(1024));
        assert_eq!(size_class(u64::MAX), Err(MemError::Overflow));
        assert_eq!(size_class_waste_permille(17), Ok(468));
    }

    #[test]
    fn c_abi_size_class() {
        let mut out: u64 = 0;
        assert_eq!(unsafe { uk_rust_mem_size_class(17, &mut out) }, 0);
        assert_eq!(out, 32);
        assert_eq!(unsafe { uk_rust_mem_size_class(u64::MAX, &mut out) }, -3);
        assert_eq!(unsafe { uk_rust_mem_size_class(17, std::ptr::null_mut()) },
                   -1);
    }

    // ---- phase3 free-list / 延迟归还 ----

    #[test]
    fn fl_alloc_split_offsets() {
        let mut fl = FreeList::new(1024).unwrap();
        assert_eq!(fl.fl_alloc(17, 8), Ok(0)); // class 32
        assert_eq!(fl.fl_alloc(16, 16), Ok(32));
        assert_eq!(fl.fl_alloc(100, 8), Ok(48)); // class 128
        let r = fl.external_fragmentation();
        assert_eq!((r.live_count, r.live_bytes), (3, 176));
        assert_eq!((r.free_bytes, r.largest_free, r.free_blocks),
                   (848, 848, 1));
        assert_eq!(r.frag_permille, 0);
        assert!(fl.split_count >= 2);
    }

    #[test]
    fn fl_bad_region_and_oom_no_state_change() {
        assert!(matches!(FreeList::new(0), Err(MemError::BadAlign)));
        assert!(matches!(FreeList::new(100), Err(MemError::BadAlign)));
        let mut fl = FreeList::new(256).unwrap();
        assert_eq!(fl.fl_alloc(200, 8), Ok(0)); // class 256 整区
        assert_eq!(fl.fl_alloc(16, 8), Err(MemError::OverCap));
        let r = fl.external_fragmentation();
        assert_eq!((r.live_count, r.free_bytes), (1, 0));
    }

    #[test]
    fn fl_free_reuse_and_double_free() {
        let mut fl = FreeList::new(1024).unwrap();
        let a = fl.fl_alloc(32, 8).unwrap();
        let _b = fl.fl_alloc(32, 8).unwrap();
        assert_eq!(fl.fl_free(a), Ok(32));
        assert_eq!(fl.fl_free(a), Err(MemError::BadFree));
        assert_eq!(fl.fl_free(999), Err(MemError::BadFree));
        // 同 class 再分配复用归还槽
        assert_eq!(fl.fl_alloc(32, 8), Ok(a));
        assert_eq!(fl.reuse_count, 1);
    }

    #[test]
    fn fl_coalesce_neighbors() {
        let mut fl = FreeList::new(512).unwrap();
        let a = fl.fl_alloc(64, 8).unwrap();
        let b = fl.fl_alloc(64, 8).unwrap();
        let c = fl.fl_alloc(64, 8).unwrap();
        fl.fl_free(a).unwrap();
        fl.fl_free(c).unwrap();
        let r = fl.external_fragmentation();
        assert_eq!(r.free_blocks, 2); // [0,64) 与 [192,512)
        fl.fl_free(b).unwrap();
        let r = fl.external_fragmentation();
        assert_eq!((r.free_blocks, r.free_bytes, r.largest_free),
                   (1, 512, 512));
        assert!(fl.coalesce_count >= 2);
    }

    #[test]
    fn fl_external_fragmentation_permille() {
        let mut fl = FreeList::new(1024).unwrap();
        let _a = fl.fl_alloc(256, 8).unwrap();
        let b = fl.fl_alloc(256, 8).unwrap();
        let _c = fl.fl_alloc(256, 8).unwrap();
        fl.fl_free(b).unwrap();
        // free = 256 (中洞) + 256 (尾) = 512, largest 256
        let r = fl.external_fragmentation();
        assert_eq!((r.free_bytes, r.largest_free, r.free_blocks),
                   (512, 256, 2));
        assert_eq!(r.frag_permille, 500);
        // 大块装不下中洞/尾段各自 256, 512 请求 OverCap
        assert_eq!(fl.fl_alloc(512, 8), Err(MemError::OverCap));
    }

    #[test]
    fn fl_alignment_offset() {
        let mut fl = FreeList::new(4096).unwrap();
        let _a = fl.fl_alloc(16, 8).unwrap();
        let b = fl.fl_alloc(16, 256).unwrap();
        assert_eq!(b % 256, 0);
        assert_eq!(b, 256);
    }

    #[test]
    fn defer_free_drain_limit_fifo() {
        let mut fl = FreeList::new(1024).unwrap();
        let a = fl.fl_alloc(64, 8).unwrap();
        let b = fl.fl_alloc(64, 8).unwrap();
        let c = fl.fl_alloc(64, 8).unwrap();
        fl.defer_free(a).unwrap();
        fl.defer_free(b).unwrap();
        fl.defer_free(c).unwrap();
        // 延迟期仍占账, 不可复用/不可直归还/不可重复登记
        assert_eq!(fl.fl_free(a), Err(MemError::DeferredPending));
        assert_eq!(fl.defer_free(a), Err(MemError::DeferredPending));
        assert_eq!(fl.defer_free(999), Err(MemError::BadFree));
        let r = fl.external_fragmentation();
        assert_eq!((r.deferred_count, r.deferred_bytes), (3, 192));
        assert_eq!(r.live_bytes, 192);
        assert_eq!(fl.drain_deferred(Some(2)), (2, 128));
        assert_eq!(fl.external_fragmentation().deferred_count, 1);
        assert_eq!(fl.drain_deferred(None), (1, 64));
        let r = fl.external_fragmentation();
        assert_eq!((r.free_blocks, r.free_bytes), (1, 1024));
        assert_eq!(fl.drain_deferred(None), (0, 0));
    }

    // ---- phase3 两阶段借用 / 诊断 / 作用域借出 ----

    #[test]
    fn two_phase_reserve_allows_shared_blocks_exclusive() {
        let mut m = MemManager::new();
        let h = m.alloc(32, 8).unwrap();
        let r = m.reserve_two_phase(h).unwrap();
        let s = m.borrow_shared(h).unwrap(); // 预留期可读
        assert_eq!(m.borrow_mut(h), Err(MemError::BorrowConflict));
        assert_eq!(m.checkout(h), Err(MemError::BorrowConflict));
        assert_eq!(m.free(h), Err(MemError::BorrowOutlivesOwner));
        assert_eq!(m.reserve_two_phase(h),
                   Err(MemError::BorrowConflict));
        // 共享未归还激活冲突, 预留保留可重试
        assert_eq!(m.activate_two_phase(r),
                   Err(MemError::BorrowConflict));
        m.end_borrow(s).unwrap();
        let w = m.activate_two_phase(r).unwrap();
        assert_eq!(m.borrow_shared(h), Err(MemError::BorrowConflict));
        m.end_borrow(w).unwrap();
        assert!(m.free(h).is_ok());
    }

    #[test]
    fn two_phase_cancel_and_unknown() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let r = m.reserve_two_phase(h).unwrap();
        assert_eq!(m.cancel_two_phase(r), Ok(h));
        assert_eq!(m.cancel_two_phase(r), Err(MemError::StaleBorrow));
        assert_eq!(m.activate_two_phase(r), Err(MemError::StaleBorrow));
        let w = m.borrow_mut(h).unwrap();
        assert_eq!(m.reserve_two_phase(h),
                   Err(MemError::BorrowConflict));
        m.end_borrow(w).unwrap();
    }

    #[test]
    fn conflict_report_locates_blockers() {
        let mut m = MemManager::new();
        let h = m.alloc(32, 8).unwrap();
        let rep = m.conflict_report(h).unwrap();
        assert!(rep.exclusive_ready);
        assert_eq!((rep.shared_borrows, rep.checkouts,
                    rep.reservations), (0, 0, 0));
        let s = m.borrow_shared(h).unwrap();
        let r = m.reserve_two_phase(h).unwrap();
        m.pin(h).unwrap();
        let rep = m.conflict_report(h).unwrap();
        assert_eq!((rep.shared_borrows, rep.reservations), (1, 1));
        assert!(rep.pinned && !rep.exclusive_ready);
        assert_eq!(rep.strong, 1);
        m.end_borrow(s).unwrap();
        m.cancel_two_phase(r).unwrap();
        assert!(m.conflict_report(h).unwrap().exclusive_ready);
    }

    #[test]
    fn checkout_in_scope_auto_return() {
        let mut m = MemManager::new();
        let h = m.alloc(32, 8).unwrap();
        assert_eq!(m.checkout_in_scope(h), Err(MemError::StaleBorrow));
        m.begin_scope();
        let t = m.checkout_in_scope(h).unwrap();
        m.write_checked(t, 0, b"scoped").unwrap();
        m.end_scope().unwrap(); // 自动归还
        assert_eq!(m.return_checkout(t), Err(MemError::DoubleReturn));
        assert_eq!(m.read(h, 0, 6).unwrap(), b"scoped");
        assert!(m.free(h).is_ok());
    }

    #[test]
    fn fl_tail_remainder_swallowed() {
        // region 272: alloc class256 后尾 16 可分裂; alloc class16
        // 后尾 0; 构造尾 <16: region 288, class256 尾 32 分裂,
        // 再 class32 整吞尾段
        let mut fl = FreeList::new(288).unwrap();
        assert_eq!(fl.fl_alloc(256, 8), Ok(0));
        assert_eq!(fl.fl_alloc(17, 8), Ok(256)); // class32 整吞 32
        assert_eq!(fl.external_fragmentation().free_bytes, 0);
        assert_eq!(fl.fl_free(256), Ok(32));
    }

    #[test]
    fn deferred_block_not_reusable_until_drain() {
        let mut fl = FreeList::new(256).unwrap();
        let a = fl.fl_alloc(256, 8).unwrap();
        fl.defer_free(a).unwrap();
        assert_eq!(fl.fl_alloc(16, 8), Err(MemError::OverCap));
        assert_eq!(fl.drain_deferred(None), (1, 256));
        assert_eq!(fl.fl_alloc(16, 8), Ok(0));
        assert_eq!(fl.reuse_count, 1);
    }

    #[test]
    fn plain_checkout_survives_scope_end() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let t = m.checkout(h).unwrap();
        m.begin_scope();
        m.end_scope().unwrap();
        assert_eq!(m.checkout_handle(t), Ok(h)); // 普通借出不自动归还
        m.return_checkout(t).unwrap();
        assert!(m.free(h).is_ok());
    }

    // ---- phase4 memsz 单账 / 合一 / 借用深化 ----

    #[test]
    fn memsz_ensure_grows_and_syncs() {
        let mut l = MemszLedger::new();
        assert_eq!(l.guest_committed(), MIN_COMMIT);
        assert_eq!(l.memsz_ensure(1), Ok(MIN_COMMIT));
        // ensure 口径 used+need (phase1): 恰装下不倍增, 越界才倍增
        assert_eq!(l.memsz_ensure(MIN_COMMIT), Ok(MIN_COMMIT));
        assert_eq!(l.memsz_ensure(MIN_COMMIT + 1), Ok(MIN_COMMIT * 2));
        assert_eq!(l.memsz_ensure(MAX_COMMIT + 1),
                   Err(MemError::OverCap));
        assert_eq!(l.guest_committed(), MIN_COMMIT * 2); // 失败不改账
    }

    #[test]
    fn memsz_charge_discharge_no_shrink() {
        let mut l = MemszLedger::new();
        l.memsz_charge(MIN_COMMIT + 1).unwrap();
        assert_eq!(l.guest_committed(), MIN_COMMIT * 2);
        l.memsz_discharge(MIN_COMMIT + 1);
        assert_eq!(l.budget.used, 0);
        assert_eq!(l.guest_committed(), MIN_COMMIT * 2); // 提交档不回缩
    }

    #[test]
    fn memsz_reconcile_drift_named() {
        let mut l = MemszLedger::new();
        let r = l.memsz_reconcile(MIN_COMMIT);
        assert_eq!(r.drift, 0);
        assert!(r.in_bounds);
        let r = l.memsz_reconcile(MIN_COMMIT * 2);
        assert_eq!(r.drift, MIN_COMMIT as i64);
        assert_eq!(l.drift_events, 1);
        assert_eq!(l.guest_committed(), MIN_COMMIT); // 观测不改账
        let r = l.memsz_reconcile(12345);
        assert!(!r.in_bounds);
        assert_eq!(l.drift_events, 2);
    }

    #[test]
    fn managed_alloc_free_dual_ledger() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let (h, off) = r.alloc_managed(100, 8).unwrap();
        assert_eq!(off, 0);
        assert_eq!(r.offset_of(h), Some(0));
        r.manager.write(h, 0, b"managed!").unwrap();
        assert_eq!(r.manager.read(h, 0, 8).unwrap(), b"managed!");
        assert_eq!(r.free_managed(h), Ok(128)); // size class 128
        assert_eq!(r.offset_of(h), None);
        let (h2, off2) = r.alloc_managed(100, 8).unwrap();
        assert_eq!(off2, 0); // 槽复用
        assert_eq!(r.freelist.reuse_count, 1);
        r.free_managed(h2).unwrap();
    }

    #[test]
    fn managed_alloc_overcap_rolls_back_handle() {
        let mut r = ManagedRegion::new(256).unwrap();
        let (h, _) = r.alloc_managed(256, 8).unwrap();
        let used_before = r.manager.budget.used;
        assert_eq!(r.alloc_managed(16, 8), Err(MemError::OverCap));
        assert_eq!(r.manager.budget.used, used_before); // 句柄账回滚
        assert_eq!(r.manager.live_bytes(), 256);
        r.free_managed(h).unwrap();
    }

    #[test]
    fn managed_defer_return_blocked_by_checkout() {
        let mut r = ManagedRegion::new(1024).unwrap();
        let (h, _) = r.alloc_managed(64, 8).unwrap();
        let t = r.manager.checkout(h).unwrap();
        assert_eq!(r.defer_return(h), Err(MemError::BorrowConflict));
        r.manager.return_checkout(t).unwrap();
        r.defer_return(h).unwrap();
        assert_eq!(r.defer_return(h), Err(MemError::DeferredPending));
        // 登记期写/读保留, 偏移不可复用面由 free-list 账钉版
        r.manager.write(h, 0, b"defer").unwrap();
        assert_eq!(r.manager.read(h, 0, 5).unwrap(), b"defer");
    }

    #[test]
    fn managed_pressure_drain_threshold() {
        let mut r = ManagedRegion::new(1024).unwrap();
        let (a, _) = r.alloc_managed(512, 8).unwrap();
        let (b, _) = r.alloc_managed(256, 8).unwrap();
        r.defer_return(b).unwrap();
        // 空闲 256/1024=250 permille 不低于阈值 250: 不排空
        let rep = r.pressure_drain();
        assert_eq!(rep.drained_count, 0);
        assert_eq!(rep.deferred_left, 1);
        let (c, _) = r.alloc_managed(128, 8).unwrap();
        // 空闲 128/1024=125 < 250: 自动排空
        let rep = r.pressure_drain();
        assert_eq!(rep.drained_count, 1);
        assert_eq!(rep.drained_bytes, 256);
        assert_eq!(rep.deferred_left, 0);
        assert_eq!(r.pressure_drains, 1);
        r.free_managed(a).unwrap();
        r.free_managed(c).unwrap();
    }

    #[test]
    fn managed_alloc_under_pressure_retries() {
        let mut r = ManagedRegion::new(256).unwrap();
        let (h, _) = r.alloc_managed(256, 8).unwrap();
        r.defer_return(h).unwrap();
        // 延迟块占账装不下 -> 排空后重试成功, 偏移复用
        let (h2, off) = r.alloc_under_pressure(16, 8).unwrap();
        assert_eq!(off, 0);
        assert_eq!(r.pressure_drains, 1);
        assert_eq!(r.free_managed(h), Ok(0)); // 偏移已排空, 只收尾句柄账
        r.free_managed(h2).unwrap();
    }

    #[test]
    fn conflict_detail_locates_tokens() {
        let mut m = MemManager::new();
        let h = m.alloc(32, 8).unwrap();
        m.begin_scope();
        let s1 = m.borrow_shared(h).unwrap();
        let s2 = m.borrow_shared(h).unwrap();
        let d = m.conflict_detail(h).unwrap();
        assert_eq!(d.shared_tokens, vec![s1, s2]);
        assert_eq!(d.mut_token, None);
        assert_eq!(d.scope_depth, 1);
        assert_eq!(d.borrow_rows.len(), 2);
        assert!(!d.exclusive_ready);
        m.end_borrow(s1).unwrap();
        m.end_borrow(s2).unwrap();
        m.end_scope().unwrap();
        assert!(m.conflict_detail(h).unwrap().exclusive_ready);
        m.free(h).unwrap();
    }

    #[test]
    fn reservation_priority_queue_order() {
        let mut m = MemManager::new();
        let a = m.alloc(16, 8).unwrap();
        let b = m.alloc(16, 8).unwrap();
        let c = m.alloc(16, 8).unwrap();
        let ta = m.reserve_two_phase_prio(a, 1, Some(100)).unwrap();
        let tb = m.reserve_two_phase_prio(b, 9, Some(50)).unwrap();
        let tc = m.reserve_two_phase_prio(c, 9, Some(10)).unwrap();
        let q = m.reservation_queue();
        assert_eq!(q.iter().map(|r| r.0).collect::<Vec<_>>(),
                   vec![tc, tb, ta]);
        m.cancel_two_phase(ta).unwrap();
        m.cancel_two_phase(tb).unwrap();
        m.cancel_two_phase(tc).unwrap();
    }

    #[test]
    fn reservation_timeout_expires_and_frees() {
        let mut m = MemManager::new();
        let h = m.alloc(16, 8).unwrap();
        let t = m.reserve_two_phase_prio(h, 5, Some(10)).unwrap();
        assert_eq!(m.borrow_mut(h), Err(MemError::BorrowConflict));
        assert_eq!(m.advance_tick(9), Vec::<u64>::new());
        assert_eq!(m.advance_tick(1), vec![t]);
        assert_eq!(m.current_tick(), 10);
        assert_eq!(m.activate_two_phase(t), Err(MemError::StaleBorrow));
        let w = m.borrow_mut(h).unwrap(); // 过期后独占面恢复
        m.end_borrow(w).unwrap();
        // 无超时预留不被推进回收
        let t2 = m.reserve_two_phase(h).unwrap();
        assert_eq!(m.advance_tick(1000), Vec::<u64>::new());
        m.cancel_two_phase(t2).unwrap();
        m.free(h).unwrap();
    }

    #[test]
    fn reborrow_cross_reservation() {
        let mut m = MemManager::new();
        let h = m.alloc(32, 8).unwrap();
        let parent = m.borrow_shared(h).unwrap();
        let r = m.reserve_two_phase(h).unwrap();
        // 预留期共享父 reborrow 共享子可读, 父挂起
        let child = m.reborrow(parent, false).unwrap();
        assert!(m.borrow_suspended(parent).unwrap());
        let d = m.conflict_detail(h).unwrap();
        assert_eq!(d.shared_tokens.len(), 2);
        assert_eq!(d.reservation_tokens, vec![r]);
        // 共享未全归还激活冲突且预留保留
        assert_eq!(m.activate_two_phase(r),
                   Err(MemError::BorrowConflict));
        m.end_borrow(child).unwrap();
        assert_eq!(m.activate_two_phase(r),
                   Err(MemError::BorrowConflict)); // 父仍在
        m.end_borrow(parent).unwrap();
        let w = m.activate_two_phase(r).unwrap();
        m.end_borrow(w).unwrap();
        m.free(h).unwrap();
    }

    #[test]
    fn reserve_during_reborrow_child_live() {
        let mut m = MemManager::new();
        let h = m.alloc(32, 8).unwrap();
        let parent = m.borrow_shared(h).unwrap();
        let child = m.reborrow(parent, false).unwrap();
        // 子借用存活期预留可登记 (共享面), 激活被挡
        let r = m.reserve_two_phase_prio(h, 3, None).unwrap();
        assert_eq!(m.activate_two_phase(r),
                   Err(MemError::BorrowConflict));
        m.end_borrow(child).unwrap();
        m.end_borrow(parent).unwrap();
        let w = m.activate_two_phase(r).unwrap();
        m.end_borrow(w).unwrap();
        m.free(h).unwrap();
    }

    #[test]
    fn managed_arena_checkout_linkage() {
        // 合一面与 arena/checkout 联动: arena 批量归还后偏移账
        // 仍须逐个 free_managed 收尾, checkout 挡 defer_return
        let mut r = ManagedRegion::new(2048).unwrap();
        let (h, off) = r.alloc_managed(64, 8).unwrap();
        let t = r.manager.checkout(h).unwrap();
        r.manager.write_checked(t, 0, b"link").unwrap();
        assert_eq!(r.defer_return(h), Err(MemError::BorrowConflict));
        r.manager.return_checkout(t).unwrap();
        assert_eq!(r.manager.read(h, 0, 4).unwrap(), b"link");
        assert_eq!(r.free_managed(h), Ok(64));
        assert_eq!(off, 0);
        assert_eq!(r.freelist.external_fragmentation().free_bytes,
                   2048);
    }

    // ---- phase5 单测 ----

    #[test]
    fn memsz_committed_tiers() {
        assert_eq!(memsz_committed_for(0), Ok(MIN_COMMIT));
        assert_eq!(memsz_committed_for(MIN_COMMIT), Ok(MIN_COMMIT));
        assert_eq!(memsz_committed_for(MIN_COMMIT + 1),
                   Ok(MIN_COMMIT * 2));
        assert_eq!(memsz_committed_for(MAX_COMMIT), Ok(MAX_COMMIT));
        assert_eq!(memsz_committed_for(MAX_COMMIT + 1),
                   Err(MemError::OverCap));
        // 与单账 ensure 同口径对拍
        let mut l = MemszLedger::new();
        assert_eq!(l.memsz_ensure(300_000_000),
                   memsz_committed_for(300_000_000));
    }

    #[test]
    fn memsz_c_abi() {
        let mut out = 0u64;
        assert_eq!(unsafe {
            uk_rust_mem_memsz_committed(300_000_000, &mut out)
        }, 0);
        assert_eq!(out, 536_870_912);
        assert_eq!(unsafe {
            uk_rust_mem_memsz_committed(2_000_000_000, &mut out)
        }, -3);
        assert_eq!(unsafe {
            uk_rust_mem_memsz_committed(1, std::ptr::null_mut())
        }, -1);
        let (mut drift, mut inb) = (0i64, 0u64);
        assert_eq!(unsafe {
            uk_rust_mem_memsz_reconcile(536_870_912, 268_435_456,
                                        &mut drift, &mut inb)
        }, 0);
        assert_eq!((drift, inb), (-268_435_456, 1));
        assert_eq!(unsafe {
            uk_rust_mem_memsz_reconcile(536_870_912, 12345,
                                        &mut drift, &mut inb)
        }, 0);
        assert_eq!(inb, 0);
    }

    #[test]
    fn conflict_pack_bytes() {
        let p = conflict_pack(2, true, 1, 1, 3);
        assert_eq!(p & 0xff, 2);
        assert_eq!((p >> 8) & 0xff, 1);
        assert_eq!((p >> 40) & 1, 0);
        assert_eq!((conflict_pack(0, false, 0, 0, 0) >> 40) & 1, 1);
        assert_eq!(conflict_pack(999, false, 0, 0, 0) & 0xff, 255);
        let mut out = 0u64;
        assert_eq!(unsafe {
            uk_rust_mem_conflict_pack(2, 1, 1, 1, 3, &mut out)
        }, 0);
        assert_eq!(out, p);
    }

    #[test]
    fn managed_arena_return_syncs_offsets() {
        let mut r = ManagedRegion::new(2048).unwrap();
        let arena = r.begin_managed_arena();
        let (a, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        let (b, _) = r.arena_alloc_managed(arena, 128, 8).unwrap();
        r.manager.write(a, 0, b"arena").unwrap();
        assert_eq!(r.manager.read(a, 0, 5).unwrap(), b"arena");
        assert_eq!(r.arena_return_managed(arena), Ok((2, 192)));
        assert_eq!(r.freelist.external_fragmentation().free_bytes,
                   2048);
        assert_eq!(r.offset_of(b), None);
        assert_eq!(r.arena_return_managed(arena),
                   Err(MemError::ArenaUnknown));
        assert_eq!(r.arena_alloc_managed(999, 8, 8),
                   Err(MemError::ArenaUnknown));
    }

    #[test]
    fn managed_arena_conflict_no_partial() {
        let mut r = ManagedRegion::new(2048).unwrap();
        let arena = r.begin_managed_arena();
        let (a, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        let (b, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        let t = r.manager.checkout(b).unwrap();
        assert_eq!(r.arena_return_managed(arena),
                   Err(MemError::BorrowOutlivesOwner));
        // 整批未归还: 双账原样
        assert!(r.offset_of(a).is_some());
        assert!(r.offset_of(b).is_some());
        r.manager.return_checkout(t).unwrap();
        assert_eq!(r.arena_return_managed(arena), Ok((2, 128)));
    }

    #[test]
    fn managed_arena_deferred_member() {
        let mut r = ManagedRegion::new(2048).unwrap();
        let arena = r.begin_managed_arena();
        let (a, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        let (_b, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        r.defer_return(a).unwrap();
        assert_eq!(r.arena_return_managed(arena), Ok((2, 64)));
        assert_eq!(r.freelist.external_fragmentation().free_bytes,
                   2048);
    }

    #[test]
    fn graded_drain_levels() {
        // region 4096: 占满后延迟 4 件, 空闲率 0 -> level3 全排
        let mut r = ManagedRegion::new(4096).unwrap();
        let mut hs = Vec::new();
        for _ in 0..4 {
            hs.push(r.alloc_managed(1024, 8).unwrap().0);
        }
        for h in &hs {
            r.defer_return(*h).unwrap();
        }
        let rep = r.pressure_drain_graded();
        assert_eq!(rep.level, 3);
        assert_eq!(rep.drained_count, 4);
        assert_eq!(rep.deferred_left, 0);
        // 空闲充足 level0 不排
        let mut r2 = ManagedRegion::new(8192).unwrap();
        let (h, _) = r2.alloc_managed(64, 8).unwrap();
        r2.defer_return(h).unwrap();
        let rep2 = r2.pressure_drain_graded();
        assert_eq!(rep2.level, 0);
        assert_eq!(rep2.drained_count, 0);
        assert_eq!(rep2.deferred_left, 1);
    }

    #[test]
    fn graded_drain_partial_limit() {
        // region 2048 占 1536 (空闲 512=250 permille) -> level1
        // 排四分之一: 延迟 4 件只排 1 件, 余登记保留可再排
        let mut r = ManagedRegion::new(2048).unwrap();
        let mut hs = Vec::new();
        for size in [512u64, 512, 256, 256] {
            hs.push(r.alloc_managed(size, 8).unwrap().0);
        }
        for h in &hs {
            r.defer_return(*h).unwrap();
        }
        let rep = r.pressure_drain_graded();
        assert_eq!(rep.free_permille, 250);
        assert_eq!(rep.level, 1);
        assert_eq!(rep.drained_count, 1);
        assert_eq!(rep.deferred_left, 3);
        // 排空后空闲率升, 再排仍按新档限量不全排
        let rep2 = r.pressure_drain_graded();
        assert!(rep2.drained_count <= 1);
        assert!(rep2.deferred_left >= 2);
    }

    #[test]
    fn waiter_immediate_grant() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let t = m.reserve_waiter(h, 5, None).unwrap();
        assert!(m.waiter_queue().is_empty());
        let w = m.activate_two_phase(t).unwrap();
        m.end_borrow(w).unwrap();
        m.free(h).unwrap();
    }

    #[test]
    fn waiter_queue_aging_fairness() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let hold = m.reserve_two_phase(h).unwrap();
        let low = m.reserve_waiter(h, 1, None).unwrap();
        m.advance_tick(80);
        let high = m.reserve_waiter(h, 5, None).unwrap();
        // low 老化 80/8=10 -> 有效 11 > high 5, 队首为 low
        let q = m.waiter_queue();
        assert_eq!(q.len(), 2);
        assert_eq!(q[0].0, low);
        assert_eq!(q[0].2, 11);
        assert_eq!(q[1].0, high);
        m.cancel_two_phase(hold).unwrap();
        assert_eq!(m.promote_waiters(), vec![low]);
        assert_eq!(m.waiter_queue().len(), 1);
        assert_eq!(m.cancel_waiter(high), Ok(h));
        assert_eq!(m.cancel_waiter(high), Err(MemError::StaleBorrow));
    }

    #[test]
    fn waiter_promote_after_checkout_return() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let t = m.checkout(h).unwrap();
        let w = m.reserve_waiter(h, 3, None).unwrap();
        assert!(m.promote_waiters().is_empty());
        m.return_checkout(t).unwrap();
        assert_eq!(m.promote_waiters(), vec![w]);
        let mut_tok = m.activate_two_phase(w).unwrap();
        m.end_borrow(mut_tok).unwrap();
        m.free(h).unwrap();
    }

    #[test]
    fn waiter_expiry_dropped_on_promote() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let hold = m.reserve_two_phase(h).unwrap();
        let _w = m.reserve_waiter(h, 3, Some(5)).unwrap();
        m.advance_tick(5);
        m.cancel_two_phase(hold).unwrap();
        assert!(m.promote_waiters().is_empty());
        assert!(m.waiter_queue().is_empty());
        // 独占面恢复可直接预留
        let t = m.reserve_waiter(h, 1, None).unwrap();
        m.cancel_two_phase(t).unwrap();
    }

    #[test]
    fn preempt_low_priority_reservation() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let shared = m.borrow_shared(h).unwrap();
        let low = m.reserve_two_phase_prio(h, 1, None).unwrap();
        let (tok, preempted) = m.preempt_reservation(h, 9, None)
            .unwrap();
        assert_eq!(preempted, Some(low));
        // 被抢占 token 激活具名拒
        assert_eq!(m.activate_two_phase(low),
                   Err(MemError::StaleBorrow));
        // 共享借用未归还激活仍挡, 预留保留
        assert_eq!(m.activate_two_phase(tok),
                   Err(MemError::BorrowConflict));
        m.end_borrow(shared).unwrap();
        let w = m.activate_two_phase(tok).unwrap();
        m.end_borrow(w).unwrap();
        m.free(h).unwrap();
    }

    #[test]
    fn preempt_not_higher_queues() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let hold = m.reserve_two_phase_prio(h, 9, None).unwrap();
        let (tok, preempted) = m.preempt_reservation(h, 9, None)
            .unwrap();
        assert_eq!(preempted, None);
        assert_eq!(m.waiter_queue().len(), 1);
        assert_eq!(m.waiter_queue()[0].0, tok);
        m.cancel_two_phase(hold).unwrap();
        assert_eq!(m.promote_waiters(), vec![tok]);
    }
    // ---- phase6 单测 ----

    #[test]
    fn memsz_observe_matches_and_drift() {
        let r = memsz_observe(1, MIN_COMMIT).unwrap();
        assert_eq!(r.expected_committed, MIN_COMMIT);
        assert_eq!(r.drift, 0);
        assert!(r.in_bounds && r.matches);
        let r = memsz_observe(300_000_000, 536_870_912).unwrap();
        assert_eq!(r.expected_committed, 536_870_912);
        assert!(r.matches);
        // 观测少报一档: drift 负、界内、不匹配点名
        let r = memsz_observe(300_000_000, MIN_COMMIT).unwrap();
        assert_eq!(r.drift, -268_435_456);
        assert!(r.in_bounds && !r.matches);
    }

    #[test]
    fn memsz_observe_over_cap_and_out_of_bounds() {
        assert_eq!(memsz_observe(MAX_COMMIT + 1, MIN_COMMIT),
                   Err(MemError::OverCap));
        // 384MiB 非 2 的幂: 界外点名不冒充匹配
        let r = memsz_observe(300_000_000, 402_653_184).unwrap();
        assert_eq!(r.drift, -134_217_728);
        assert!(!r.in_bounds && !r.matches);
        // 观测 0 界外
        let r = memsz_observe(1, 0).unwrap();
        assert!(!r.in_bounds && !r.matches);
    }

    #[test]
    fn conflict_pack_unpack_roundtrip() {
        let packed = conflict_pack(2, true, 1, 1, 3);
        let f = conflict_unpack(packed).unwrap();
        assert_eq!(f, ConflictPackFields {
            shared: 2, mut_present: true, checkouts: 1,
            reservations: 1, scope_depth: 3,
            exclusive_ready: false,
        });
        // 全空独占就绪位
        let f = conflict_unpack(conflict_pack(0, false, 0, 0, 0))
            .unwrap();
        assert!(f.exclusive_ready);
        // 计数截断 255 后解包如实回报截断值
        let f = conflict_unpack(conflict_pack(300, false, 0, 0, 0))
            .unwrap();
        assert_eq!(f.shared, 255);
        assert!(!f.exclusive_ready);
        // 保留位非零具名拒
        assert_eq!(conflict_unpack(packed | (1 << 60)),
                   Err(MemError::Overflow));
    }

    #[test]
    fn conflict_pack_detail_handle() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let f = conflict_unpack(m.conflict_pack_detail(h).unwrap())
            .unwrap();
        assert!(f.exclusive_ready && f.shared == 0);
        let shared = m.borrow_shared(h).unwrap();
        m.begin_scope();
        let f = conflict_unpack(m.conflict_pack_detail(h).unwrap())
            .unwrap();
        assert_eq!(f.shared, 1);
        assert_eq!(f.scope_depth, 1);
        assert!(!f.exclusive_ready);
        m.end_scope().unwrap();
        m.end_borrow(shared).unwrap();
        let f = conflict_unpack(m.conflict_pack_detail(h).unwrap())
            .unwrap();
        assert!(f.exclusive_ready);
        m.free(h).unwrap();
    }

    #[test]
    fn graded_thresholds_default_matches_phase5() {
        let build = || {
            let mut r = ManagedRegion::new(2048).unwrap();
            let mut hs = Vec::new();
            for size in [512u64, 512, 256, 256] {
                hs.push(r.alloc_managed(size, 8).unwrap().0);
            }
            for h in &hs {
                r.defer_return(*h).unwrap();
            }
            r
        };
        let mut a = build();
        let mut b = build();
        let ra = a.pressure_drain_graded();
        let rb = b.pressure_drain_graded_tuned(
            GradedThresholds::default()).unwrap();
        assert_eq!(ra, rb);
        assert_eq!(ra.level, 1);
        assert_eq!(ra.drained_count, 1);
    }

    #[test]
    fn graded_thresholds_tuned_levels_and_bad() {
        // 空闲充足默认 level0 不排; 调参抬 level1 线后同面排 1 件
        let mut r = ManagedRegion::new(8192).unwrap();
        let (h, _) = r.alloc_managed(64, 8).unwrap();
        r.defer_return(h).unwrap();
        assert_eq!(r.pressure_drain_graded().drained_count, 0);
        // 坏阈值具名拒且不排空
        let bad = GradedThresholds {
            level1_below: 250, level2_below: 500,
            level3_below: 100, frag_bump_permille: 500,
        };
        assert_eq!(r.pressure_drain_graded_tuned(bad),
                   Err(MemError::BadThreshold));
        assert_eq!(r.freelist.external_fragmentation()
                   .deferred_count, 1);
        let tuned = GradedThresholds {
            level1_below: 1000, level2_below: 990,
            level3_below: 900, frag_bump_permille: 500,
        };
        let rep = r.pressure_drain_graded_tuned(tuned).unwrap();
        assert_eq!(rep.level, 1);
        assert_eq!(rep.drained_count, 1);
        assert_eq!(rep.deferred_left, 0);
    }

    #[test]
    fn advance_tick_unified_expires_both() {
        let mut m = MemManager::new();
        let h1 = m.alloc(64, 8).unwrap();
        let h2 = m.alloc(64, 8).unwrap();
        let res = m.reserve_two_phase_prio(h1, 1, Some(5)).unwrap();
        let hold = m.reserve_two_phase(h2).unwrap();
        let waiter = m.reserve_waiter(h2, 3, Some(5)).unwrap();
        assert_eq!(m.waiter_queue().len(), 1);
        let rep = m.advance_tick_unified(5);
        assert_eq!(rep.tick, 5);
        assert_eq!(rep.expired_reservations, vec![res]);
        assert_eq!(rep.expired_waiters, vec![waiter]);
        assert!(m.waiter_queue().is_empty());
        // h1 独占面恢复可直接预留; hold 永不超时保留
        let t = m.reserve_waiter(h1, 1, None).unwrap();
        m.cancel_two_phase(t).unwrap();
        m.cancel_two_phase(hold).unwrap();
    }

    #[test]
    fn advance_tick_unified_keeps_unexpired() {
        let mut m = MemManager::new();
        let h1 = m.alloc(64, 8).unwrap();
        let h2 = m.alloc(64, 8).unwrap();
        let res = m.reserve_two_phase_prio(h1, 1, Some(10)).unwrap();
        let hold = m.reserve_two_phase(h2).unwrap();
        let waiter = m.reserve_waiter(h2, 3, Some(10)).unwrap();
        let rep = m.advance_tick_unified(5);
        assert!(rep.expired_reservations.is_empty());
        assert!(rep.expired_waiters.is_empty());
        assert_eq!(m.waiter_queue().len(), 1);
        assert_eq!(m.waiter_queue()[0].0, waiter);
        // 再推进到 deadline 两面同回收
        let rep = m.advance_tick_unified(5);
        assert_eq!(rep.expired_reservations, vec![res]);
        assert_eq!(rep.expired_waiters, vec![waiter]);
        m.cancel_two_phase(hold).unwrap();
    }

    #[test]
    fn preempt_requeue_auto_enqueues() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let low = m.reserve_two_phase_prio(h, 1, Some(100)).unwrap();
        m.advance_tick(10);
        let (tok, preempted, requeued) =
            m.preempt_reservation_requeue(h, 9, None).unwrap();
        assert_eq!(preempted, Some(low));
        let requeued = requeued.expect("被抢占者自动入队");
        assert_ne!(requeued, low);
        // 旧 token 仍失效, 入队者原优先级/原 deadline 绝对值保留
        assert_eq!(m.activate_two_phase(low),
                   Err(MemError::StaleBorrow));
        let q = m.waiter_queue();
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].0, requeued);
        assert_eq!(q[0].2, 1);
        assert_eq!(q[0].3, 100);
        // 高优先级归还后入队者晋升可激活
        m.cancel_two_phase(tok).unwrap();
        assert_eq!(m.promote_waiters(), vec![requeued]);
        let w = m.activate_two_phase(requeued).unwrap();
        m.end_borrow(w).unwrap();
        m.free(h).unwrap();
    }

    #[test]
    fn preempt_requeue_no_preempt_no_requeue() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let hold = m.reserve_two_phase_prio(h, 9, None).unwrap();
        let (tok, preempted, requeued) =
            m.preempt_reservation_requeue(h, 9, None).unwrap();
        assert_eq!(preempted, None);
        assert_eq!(requeued, None);
        // 自己入队沿 phase5 口径, hold 不受影响
        assert_eq!(m.waiter_queue().len(), 1);
        assert_eq!(m.waiter_queue()[0].0, tok);
        m.cancel_two_phase(hold).unwrap();
        assert_eq!(m.promote_waiters(), vec![tok]);
    }

    #[test]
    fn arena_realloc_grow_preserves_data() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, off) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        r.manager.write(h, 0, b"hello-phase6").unwrap();
        let (new_off, old_occ, new_occ) =
            r.arena_realloc_managed(arena, h, 512).unwrap();
        assert_eq!(old_occ, 64);
        assert_eq!(new_occ, 512);
        assert_ne!(new_off, off);
        assert_eq!(r.offset_of(h), Some(new_off));
        // 数据保 min(旧,新), 扩容清零面可写读
        assert_eq!(r.manager.read(h, 0, 12).unwrap(),
                   b"hello-phase6".to_vec());
        r.manager.write(h, 500, b"tail").unwrap();
        assert_eq!(r.manager.read(h, 500, 4).unwrap(),
                   b"tail".to_vec());
        // 旧块已归还合并: 空闲 = 4096-512
        assert_eq!(r.freelist.external_fragmentation().free_bytes,
                   4096 - 512);
        assert_eq!(r.arena_return_managed(arena), Ok((1, 512)));
    }

    #[test]
    fn arena_realloc_shrink_same_offset_and_conflict() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, off) = r.arena_alloc_managed(arena, 512, 8).unwrap();
        let (other, _) = r.alloc_managed(64, 8).unwrap();
        // 非成员/未知 arena 具名拒
        assert_eq!(r.arena_realloc_managed(arena, other, 64),
                   Err(MemError::UnknownHandle));
        assert_eq!(r.arena_realloc_managed(999, h, 64),
                   Err(MemError::ArenaUnknown));
        // 共享借用存活 realloc 与批量归还同挡
        let shared = r.arena_borrow_shared(arena, h).unwrap();
        assert_eq!(r.arena_realloc_managed(arena, h, 64),
                   Err(MemError::BorrowConflict));
        assert_eq!(r.arena_return_managed(arena),
                   Err(MemError::BorrowOutlivesOwner));
        r.manager.end_borrow(shared).unwrap();
        // 缩容装得进旧块: 偏移不变、占用如实保留
        let (new_off, old_occ, new_occ) =
            r.arena_realloc_managed(arena, h, 64).unwrap();
        assert_eq!(new_off, off);
        assert_eq!((old_occ, new_occ), (512, 512));
        assert_eq!(r.arena_return_managed(arena), Ok((1, 512)));
        r.free_managed(other).unwrap();
    }

    #[test]
    fn arena_borrow_mut_checkout_faces() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        let (other, _) = r.alloc_managed(64, 8).unwrap();
        assert_eq!(r.arena_borrow_mut(arena, other),
                   Err(MemError::UnknownHandle));
        assert_eq!(r.arena_checkout_managed(999, h),
                   Err(MemError::ArenaUnknown));
        // 可变借用挡共享/checkout/realloc
        let w = r.arena_borrow_mut(arena, h).unwrap();
        assert_eq!(r.arena_borrow_shared(arena, h),
                   Err(MemError::BorrowConflict));
        assert_eq!(r.arena_checkout_managed(arena, h),
                   Err(MemError::BorrowConflict));
        assert_eq!(r.arena_realloc_managed(arena, h, 128),
                   Err(MemError::BorrowConflict));
        r.manager.end_borrow(w).unwrap();
        // 借出挡可变借用, 归还后恢复
        let co = r.arena_checkout_managed(arena, h).unwrap();
        r.manager.write_checked(co, 0, b"arena").unwrap();
        assert_eq!(r.manager.read_checked(co, 0, 5).unwrap(),
                   b"arena".to_vec());
        assert_eq!(r.arena_borrow_mut(arena, h),
                   Err(MemError::BorrowConflict));
        r.manager.return_checkout(co).unwrap();
        assert_eq!(r.arena_return_managed(arena), Ok((1, 64)));
        r.free_managed(other).unwrap();
    }

    #[test]
    fn arena_realloc_over_cap_no_state_change() {
        let mut r = ManagedRegion::new(1024).unwrap();
        let arena = r.begin_managed_arena();
        let (h, off) = r.arena_alloc_managed(arena, 512, 8).unwrap();
        let (_b, _) = r.arena_alloc_managed(arena, 512, 8).unwrap();
        r.manager.write(h, 0, b"keep").unwrap();
        // region 占满, 扩容新块装不下 OverCap 双账不改
        assert_eq!(r.arena_realloc_managed(arena, h, 1024),
                   Err(MemError::OverCap));
        assert_eq!(r.offset_of(h), Some(off));
        assert_eq!(r.manager.read(h, 0, 4).unwrap(),
                   b"keep".to_vec());
        assert_eq!(r.freelist.external_fragmentation().free_bytes, 0);
        assert_eq!(r.arena_return_managed(arena), Ok((2, 1024)));
    }
    // ---- phase7 单测 ----

    #[test]
    fn memsz_alarm_levels() {
        // 一致 0; 小漂移界内未超 warn 1; 大漂移 2; 界外 2
        assert_eq!(memsz_alarm_level(1, MIN_COMMIT, 100),
                   Ok((0, 0)));
        // need 300M 期望 512MiB, 观测 512MiB 一致
        assert_eq!(memsz_alarm_level(300_000_000, 536_870_912, 100),
                   Ok((0, 0)));
        // 观测 256MiB: drift 500 permille > warn 100 -> 2
        assert_eq!(memsz_alarm_level(300_000_000, MIN_COMMIT, 100),
                   Ok((2, 500)));
        // warn 放宽 500: 未超 -> 1
        assert_eq!(memsz_alarm_level(300_000_000, MIN_COMMIT, 500),
                   Ok((1, 500)));
        // 观测非 2 的幂界外 -> 2
        let (lvl, _) = memsz_alarm_level(1, MIN_COMMIT + 16, 1000)
            .unwrap();
        assert_eq!(lvl, 2);
        assert_eq!(memsz_alarm_level(1, MIN_COMMIT, 1001),
                   Err(MemError::BadThreshold));
        assert_eq!(memsz_alarm_level(MAX_COMMIT + 1, MIN_COMMIT, 100),
                   Err(MemError::OverCap));
    }

    #[test]
    fn memsz_sampler_ledger() {
        assert_eq!(MemszSampler::new(1001).err(),
                   Some(MemError::BadThreshold));
        let mut s = MemszSampler::new(100).unwrap();
        let r1 = s.sample(1, MIN_COMMIT).unwrap();
        assert_eq!((r1.level, r1.samples, r1.drift_streak),
                   (0, 1, 0));
        let r2 = s.sample(300_000_000, MIN_COMMIT).unwrap();
        assert_eq!((r2.level, r2.alarms, r2.max_drift_permille,
                    r2.drift_streak), (2, 1, 500, 1));
        let r3 = s.sample(300_000_000, MIN_COMMIT).unwrap();
        assert_eq!((r3.samples, r3.alarms, r3.drift_streak),
                   (3, 2, 2));
        // 超上限不计样本
        assert_eq!(s.sample(MAX_COMMIT + 1, MIN_COMMIT),
                   Err(MemError::OverCap));
        let r4 = s.sample(1, MIN_COMMIT).unwrap();
        assert_eq!((r4.samples, r4.drift_streak), (4, 0));
    }

    #[test]
    fn graded_level_for_matches_tuned() {
        let t = GradedThresholds::default();
        assert_eq!(graded_level_for(600, 0, t), Ok(0));
        assert_eq!(graded_level_for(400, 0, t), Ok(1));
        assert_eq!(graded_level_for(400, 600, t), Ok(2));
        assert_eq!(graded_level_for(150, 0, t), Ok(2));
        assert_eq!(graded_level_for(50, 900, t), Ok(3));
        let bad = GradedThresholds { level1_below: 100,
            level2_below: 250, level3_below: 50,
            frag_bump_permille: 500 };
        assert_eq!(graded_level_for(400, 0, bad),
                   Err(MemError::BadThreshold));
    }

    #[test]
    fn pressure_tuning_advice_faces() {
        let t = GradedThresholds::default();
        let base = GradedPressureReport { level: 0,
            drained_count: 0, drained_bytes: 0,
            free_permille: 600, frag_permille: 0,
            deferred_left: 0 };
        assert_eq!(pressure_tuning_advice(base, t), Ok((0, 0)));
        // level1 仍剩延迟 -> 建议 1
        let r = GradedPressureReport { free_permille: 400,
            deferred_left: 3, drained_count: 1, ..base };
        assert_eq!(pressure_tuning_advice(r, t), Ok((1, 1)));
        // level3 全排仍剩 -> 建议 2
        let r = GradedPressureReport { free_permille: 50,
            deferred_left: 2, drained_count: 4, ..base };
        assert_eq!(pressure_tuning_advice(r, t), Ok((3, 2)));
        // level>0 无延迟无排空 -> 建议 3
        let r = GradedPressureReport { free_permille: 400,
            ..base };
        assert_eq!(pressure_tuning_advice(r, t), Ok((1, 3)));
    }

    #[test]
    fn waiter_capped_backpressure() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let _hold = m.reserve_waiter(h, 5, None).unwrap();
        // cap=1: 首个等待者入队, 第二个 QueueFull 不半登记
        let w1 = m.reserve_waiter_capped(h, 1, None, 1).unwrap();
        assert_eq!(m.reserve_waiter_capped(h, 2, None, 1),
                   Err(MemError::QueueFull));
        assert_eq!(m.waiter_queue().len(), 1);
        assert_eq!(m.waiter_queue()[0].0, w1);
        // cap=0 被挡句柄直接拒
        assert_eq!(m.reserve_waiter_capped(h, 3, None, 0),
                   Err(MemError::QueueFull));
        // 空闲句柄直授不受 cap 挡
        let h2 = m.alloc(64, 8).unwrap();
        assert!(m.reserve_waiter_capped(h2, 1, None, 0).is_ok());
        // 未知句柄具名
        assert_eq!(m.reserve_waiter_capped(
            Handle { id: 999, generation: 1 }, 1, None, 9),
            Err(MemError::UnknownHandle));
    }

    #[test]
    fn waiter_fairness_report_faces() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let _hold = m.reserve_waiter(h, 9, None).unwrap();
        let _w1 = m.reserve_waiter(h, 1, Some(4)).unwrap();
        let _w2 = m.reserve_waiter(h, 3, None).unwrap();
        let r0 = m.waiter_fairness_report();
        assert_eq!((r0.waiters, r0.max_wait_ticks, r0.aged_count,
                    r0.expired_pending), (2, 0, 0, 0));
        assert_eq!((r0.effective_min, r0.effective_max), (1, 3));
        // 推进 16 tick: 老化 +2 两件生效, w1 过期未回收如实
        m.advance_tick(16);
        let r1 = m.waiter_fairness_report();
        assert_eq!((r1.max_wait_ticks, r1.aged_count,
                    r1.expired_pending), (16, 2, 1));
        assert_eq!((r1.effective_min, r1.effective_max), (3, 5));
        // 统一回收后过期清零
        m.advance_tick_unified(0);
        assert_eq!(m.waiter_fairness_report().expired_pending, 0);
        assert_eq!(m.waiter_fairness_report().waiters, 1);
    }

    #[test]
    fn reservation_chain_preempt_order() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        assert!(m.reservation_chain(h).is_empty());
        let t1 = m.reserve_waiter(h, 1, None).unwrap();
        let w1 = m.reserve_waiter(h, 2, None).unwrap();
        // 抢占入队: 新预留 kind0, 被抢占者与 w1 按公平序 kind1
        let (t2, preempted, requeued) =
            m.preempt_reservation_requeue(h, 9, None).unwrap();
        assert_eq!(preempted, Some(t1));
        let chain = m.reservation_chain(h);
        assert_eq!(chain.len(), 3);
        assert_eq!((chain[0].0, chain[0].1), (t2, 0));
        // w1 优先级 2 > 被抢占者 1, 公平序在前
        assert_eq!((chain[1].0, chain[1].1), (w1, 1));
        assert_eq!((chain[2].0, chain[2].1),
                   (requeued.unwrap(), 1));
    }

    #[test]
    fn freelist_grow_in_place_faces() {
        let mut fl = FreeList::new(4096).unwrap();
        let a = fl.fl_alloc(512, 8).unwrap();
        let _b = fl.fl_alloc(512, 8).unwrap();
        // a 后紧邻 b 活块, 不可原地增长
        assert!(!fl.fl_can_grow_in_place(a, 1024));
        assert_eq!(fl.fl_grow_in_place(a, 1024), None);
        // 归还 b 后相邻空闲合并, 可原地增长分裂余量
        fl.fl_free(_b).unwrap();
        assert!(fl.fl_can_grow_in_place(a, 1024));
        assert_eq!(fl.fl_grow_in_place(a, 1024), Some(1024));
        let frag = fl.external_fragmentation();
        assert_eq!((frag.live_bytes, frag.free_bytes),
                   (1024, 3072));
        // 未知偏移/装不下 None 不改状态
        assert_eq!(fl.fl_grow_in_place(2048, 64), None);
        assert_eq!(fl.fl_grow_in_place(a, 8192), None);
        assert_eq!(fl.external_fragmentation().live_bytes, 1024);
        // need<=旧占用原样回报
        assert_eq!(fl.fl_grow_in_place(a, 512), Some(1024));
    }

    #[test]
    fn freelist_grow_swallow_remainder() {
        let mut fl = FreeList::new(1024).unwrap();
        let a = fl.fl_alloc(512, 8).unwrap();
        // 相邻空闲 512, 增长需 1016 余量 8 <16 整段吞入
        assert_eq!(fl.fl_grow_in_place(a, 1016), Some(1024));
        assert_eq!(fl.external_fragmentation().free_bytes, 0);
    }

    #[test]
    fn arena_defer_and_pressure_linkage() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, _off) = r.arena_alloc_managed(arena, 2048, 8)
            .unwrap();
        let (other, _) = r.alloc_managed(64, 8).unwrap();
        // 非成员/未知 arena 具名
        assert_eq!(r.arena_defer_return(arena, other),
                   Err(MemError::UnknownHandle));
        assert_eq!(r.arena_defer_return(999, h),
                   Err(MemError::ArenaUnknown));
        r.manager.write(h, 0, b"defer").unwrap();
        r.arena_defer_return(arena, h).unwrap();
        // 重复登记具名
        assert_eq!(r.arena_defer_return(arena, h),
                   Err(MemError::DeferredPending));
        // 坏阈值不排空
        let bad = GradedThresholds { level1_below: 10,
            level2_below: 20, level3_below: 5,
            frag_bump_permille: 500 };
        assert_eq!(r.arena_pressure_drain(arena, bad),
                   Err(MemError::BadThreshold));
        assert_eq!(r.arena_pressure_drain(999,
                   GradedThresholds::default()),
                   Err(MemError::ArenaUnknown));
        // 空闲率约 49% level1 排四分之一 (1 件全排)
        let rep = r.arena_pressure_drain(
            arena, GradedThresholds::default()).unwrap();
        assert_eq!(rep.arena_members, 1);
        assert_eq!(rep.arena_deferred_left, 0);
        assert_eq!(rep.graded.drained_count, 1);
        // 排空后 free_managed 收尾句柄账, 写读删保留面
        assert_eq!(r.free_managed(h), Ok(0));
        r.free_managed(other).unwrap();
    }

    #[test]
    fn arena_realloc_in_place_grow() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, off) = r.arena_alloc_managed(arena, 512, 8)
            .unwrap();
        r.manager.write(h, 0, b"inplace").unwrap();
        // 相邻空闲够: 偏移不变扩到 1024, moved=false
        let (new_off, old_occ, new_occ, moved) =
            r.arena_realloc_in_place(arena, h, 1024).unwrap();
        assert_eq!((new_off, old_occ, new_occ, moved),
                   (off, 512, 1024, false));
        assert_eq!(r.manager.read(h, 0, 7).unwrap(),
                   b"inplace".to_vec());
        assert_eq!(r.arena_return_managed(arena), Ok((1, 1024)));
    }

    #[test]
    fn arena_realloc_in_place_fallback_move() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, off) = r.arena_alloc_managed(arena, 512, 8)
            .unwrap();
        let (_blocker, _) = r.arena_alloc_managed(arena, 512, 8)
            .unwrap();
        r.manager.write(h, 0, b"move").unwrap();
        // 相邻被挡: 沿 phase6 搬移 moved=true 数据保真
        let (new_off, old_occ, new_occ, moved) =
            r.arena_realloc_in_place(arena, h, 1024).unwrap();
        assert!(moved && new_off != off);
        assert_eq!((old_occ, new_occ), (512, 1024));
        assert_eq!(r.manager.read(h, 0, 4).unwrap(),
                   b"move".to_vec());
        assert_eq!(r.arena_return_managed(arena), Ok((2, 1536)));
    }

    #[test]
    fn arena_realloc_in_place_guards() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, _off) = r.arena_alloc_managed(arena, 512, 8)
            .unwrap();
        let (other, _) = r.alloc_managed(64, 8).unwrap();
        assert_eq!(r.arena_realloc_in_place(arena, other, 128),
                   Err(MemError::UnknownHandle));
        // 借用存活挡
        let s = r.arena_borrow_shared(arena, h).unwrap();
        assert_eq!(r.arena_realloc_in_place(arena, h, 1024),
                   Err(MemError::BorrowConflict));
        r.manager.end_borrow(s).unwrap();
        // 延迟成员挡
        r.arena_defer_return(arena, h).unwrap();
        assert_eq!(r.arena_realloc_in_place(arena, h, 1024),
                   Err(MemError::DeferredPending));
        assert_eq!(r.arena_return_managed(arena), Ok((1, 0)));
        r.free_managed(other).unwrap();
    }

    #[test]
    fn arena_pressure_no_deferred_honest() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (_h, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        // 无延迟不冒充回收
        let rep = r.arena_pressure_drain(
            arena, GradedThresholds::default()).unwrap();
        assert_eq!(rep.graded.drained_count, 0);
        assert_eq!(rep.arena_deferred_left, 0);
        assert_eq!(r.arena_return_managed(arena), Ok((1, 64)));
    }

    #[test]
    fn memsz_debounce_decide_faces() {
        assert_eq!(memsz_debounce_decide(2, 0, 3),
                   Ok((1, false, true)));
        assert_eq!(memsz_debounce_decide(2, 2, 3),
                   Ok((3, true, false)));
        assert_eq!(memsz_debounce_decide(2, 3, 3),
                   Ok((4, true, false)));
        assert_eq!(memsz_debounce_decide(0, 5, 3),
                   Ok((0, false, false)));
        assert_eq!(memsz_debounce_decide(1, 5, 3),
                   Ok((0, false, false)));
        assert_eq!(memsz_debounce_decide(2, 0, 0),
                   Err(MemError::BadThreshold));
        assert_eq!(memsz_debounce_decide(3, 0, 3),
                   Err(MemError::BadThreshold));
        assert_eq!(memsz_debounce_decide(2, 0, 1),
                   Ok((1, true, false)));
    }

    #[test]
    fn memsz_debounced_sampler_confirm_once() {
        // need 300M 期望 512MiB, 观测 256MiB level2
        let mut s = MemszDebouncedSampler::new(100, 3).unwrap();
        let r1 = s.sample(300_000_000, 268_435_456).unwrap();
        assert_eq!((r1.level2_streak, r1.confirmed_alarms,
                    r1.suppressed_alarms), (1, 0, 1));
        let r2 = s.sample(300_000_000, 268_435_456).unwrap();
        assert_eq!((r2.level2_streak, r2.confirmed_alarms,
                    r2.suppressed_alarms), (2, 0, 2));
        let r3 = s.sample(300_000_000, 268_435_456).unwrap();
        assert_eq!((r3.level2_streak, r3.confirmed_alarms,
                    r3.suppressed_alarms), (3, 1, 2));
        // streak 超过 confirm 不重复确认
        let r4 = s.sample(300_000_000, 268_435_456).unwrap();
        assert_eq!((r4.level2_streak, r4.confirmed_alarms,
                    r4.suppressed_alarms), (4, 1, 2));
        assert_eq!(r4.sample.alarms, 4);
        // 一致清 streak, 再攒满再确认一次
        let r5 = s.sample(300_000_000, 536_870_912).unwrap();
        assert_eq!((r5.level2_streak, r5.confirmed_alarms),
                   (0, 1));
        for _ in 0..3 {
            s.sample(300_000_000, 268_435_456).unwrap();
        }
        let r6 = s.sample(300_000_000, 536_870_912).unwrap();
        assert_eq!(r6.confirmed_alarms, 2);
        // 坏 confirm/warn 构造具名, 超上限不改去抖账
        assert!(matches!(MemszDebouncedSampler::new(100, 0),
                         Err(MemError::BadThreshold)));
        assert!(matches!(MemszDebouncedSampler::new(1001, 3),
                         Err(MemError::BadThreshold)));
        assert_eq!(s.sample(2_000_000_000, 268_435_456),
                   Err(MemError::OverCap));
    }

    #[test]
    fn memsz_sample_if_due_period_gate() {
        let mut s = MemszDebouncedSampler::new(100, 2).unwrap();
        assert_eq!(s.sample_if_due(0, 0, 1, 268_435_456),
                   Err(MemError::BadThreshold));
        let r0 = s.sample_if_due(0, 10, 300_000_000, 536_870_912)
            .unwrap().expect("首次到期采样");
        assert_eq!(r0.sample.samples, 1);
        // 未到期不采样不改账
        assert_eq!(s.sample_if_due(9, 10, 300_000_000, 268_435_456),
                   Ok(None));
        let r1 = s.sample_if_due(10, 10, 300_000_000, 268_435_456)
            .unwrap().expect("到期采样");
        assert_eq!(r1.sample.samples, 2);
        assert_eq!(r1.suppressed_alarms, 1);
        // 超上限失败不更新上次 tick, 同 tick 可重试
        assert_eq!(s.sample_if_due(20, 10, 2_000_000_000,
                                   268_435_456),
                   Err(MemError::OverCap));
        assert!(s.sample_if_due(20, 10, 300_000_000, 536_870_912)
            .unwrap().is_some());
    }

    #[test]
    fn pressure_tuning_apply_advice_faces() {
        let d = GradedThresholds::default();
        let (t1, a1) = pressure_tuning_apply_advice(d, 1, 100)
            .unwrap();
        assert_eq!((t1.level1_below, a1), (400, true));
        // 下调贴 floor level2+1 不越序
        let (t2, a2) = pressure_tuning_apply_advice(d, 1, 1000)
            .unwrap();
        assert_eq!((t2.level1_below, a2), (251, true));
        let (t3, a3) = pressure_tuning_apply_advice(d, 3, 100)
            .unwrap();
        assert_eq!((t3.level1_below, a3), (600, true));
        let (t4, a4) = pressure_tuning_apply_advice(d, 3, 1000)
            .unwrap();
        assert_eq!((t4.level1_below, a4), (1000, true));
        // advice 0/2 原样不冒充已调
        assert_eq!(pressure_tuning_apply_advice(d, 0, 100),
                   Ok((d, false)));
        assert_eq!(pressure_tuning_apply_advice(d, 2, 100),
                   Ok((d, false)));
        // 已贴界无可调如实 applied=false
        assert_eq!(pressure_tuning_apply_advice(t2, 1, 10),
                   Ok((t2, false)));
        assert_eq!(pressure_tuning_apply_advice(t4, 3, 10),
                   Ok((t4, false)));
        assert_eq!(pressure_tuning_apply_advice(d, 1, 0),
                   Err(MemError::BadThreshold));
        assert_eq!(pressure_tuning_apply_advice(d, 4, 10),
                   Err(MemError::BadThreshold));
        let bad = GradedThresholds { level1_below: 10,
            level2_below: 20, level3_below: 5,
            frag_bump_permille: 500 };
        assert_eq!(pressure_tuning_apply_advice(bad, 1, 10),
                   Err(MemError::BadThreshold));
    }

    #[test]
    fn preempt_capped_full_queue_destination() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let low = m.reserve_waiter(h, 1, None).unwrap();
        let w1 = m.reserve_waiter(h, 2, None).unwrap();
        // cap=1 队列已满: 抢占照常, 被抢占者入队被挡点名
        let (tok, preempted, requeued, blocked) =
            m.preempt_reservation_requeue_capped(h, 9, None, 1)
                .unwrap();
        assert_eq!(preempted, Some(low));
        assert_eq!(requeued, None);
        assert!(blocked);
        assert_eq!(m.waiter_queue().len(), 1);
        assert_eq!(m.waiter_queue()[0].0, w1);
        assert_eq!(m.activate_two_phase(low),
                   Err(MemError::StaleBorrow));
        // 新预留存活可激活
        let w = m.activate_two_phase(tok).unwrap();
        m.end_borrow(w).unwrap();
    }

    #[test]
    fn preempt_capped_room_requeues() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let low = m.reserve_two_phase_prio(h, 1, Some(100))
            .unwrap();
        m.advance_tick(10);
        let (_tok, preempted, requeued, blocked) =
            m.preempt_reservation_requeue_capped(h, 9, None, 2)
                .unwrap();
        assert_eq!(preempted, Some(low));
        assert!(!blocked);
        let requeued = requeued.expect("未满队入队");
        assert_eq!(m.waiter_queue()[0].0, requeued);
        assert_eq!(m.waiter_queue()[0].3, 100);
    }

    #[test]
    fn preempt_capped_no_preempt_full_rejects() {
        let mut m = MemManager::new();
        let h = m.alloc(64, 8).unwrap();
        let hold = m.reserve_waiter(h, 9, None).unwrap();
        let w1 = m.reserve_waiter(h, 2, None).unwrap();
        // 未严格更高且满队: QueueFull 不半登记, hold 不受影响
        assert_eq!(m.preempt_reservation_requeue_capped(
                       h, 9, None, 1),
                   Err(MemError::QueueFull));
        assert_eq!(m.waiter_queue().len(), 1);
        assert_eq!(m.waiter_queue()[0].0, w1);
        let chain = m.reservation_chain(h);
        assert_eq!(chain[0].0, hold);
        // 空闲句柄直授不受 cap=0 挡
        let h2 = m.alloc(64, 8).unwrap();
        let (tok, preempted, requeued, blocked) =
            m.preempt_reservation_requeue_capped(h2, 1, None, 0)
                .unwrap();
        assert_eq!((preempted, requeued, blocked),
                   (None, None, false));
        assert!(m.activate_two_phase(tok).is_ok());
    }

    #[test]
    fn waiter_fairness_by_handle_split() {
        let mut m = MemManager::new();
        let h1 = m.alloc(64, 8).unwrap();
        let h2 = m.alloc(64, 8).unwrap();
        assert!(m.waiter_fairness_by_handle().is_empty());
        let _a = m.reserve_waiter(h1, 9, None).unwrap();
        let _b = m.reserve_waiter(h2, 9, None).unwrap();
        let _w1 = m.reserve_waiter(h1, 1, Some(4)).unwrap();
        let _w2 = m.reserve_waiter(h1, 3, None).unwrap();
        let _w3 = m.reserve_waiter(h2, 5, None).unwrap();
        m.advance_tick(16);
        let rows = m.waiter_fairness_by_handle();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, h1);
        assert_eq!((rows[0].1.waiters, rows[0].1.max_wait_ticks,
                    rows[0].1.aged_count,
                    rows[0].1.expired_pending), (2, 16, 2, 1));
        assert_eq!((rows[0].1.effective_min,
                    rows[0].1.effective_max), (3, 5));
        assert_eq!(rows[1].0, h2);
        assert_eq!((rows[1].1.waiters, rows[1].1.aged_count,
                    rows[1].1.expired_pending), (1, 1, 0));
        // 分账件数和与全局账对账
        let global = m.waiter_fairness_report();
        assert_eq!(rows.iter().map(|(_, r)| r.waiters).sum::<u64>(),
                   global.waiters);
        assert_eq!(rows.iter().map(|(_, r)| r.expired_pending)
                       .sum::<u64>(),
                   global.expired_pending);
    }

    #[test]
    fn freelist_deferred_neighbor_faces() {
        let mut fl = FreeList::new(4096).unwrap();
        let a = fl.fl_alloc(64, 8).unwrap();
        let b = fl.fl_alloc(64, 8).unwrap();
        assert_eq!(fl.fl_deferred_neighbor(a), None);
        fl.defer_free(b).unwrap();
        assert_eq!(fl.fl_deferred_neighbor(a), Some(b));
        assert_eq!(fl.fl_deferred_neighbor(b), None);
        assert_eq!(fl.fl_deferred_neighbor(2048), None);
        fl.drain_deferred(None);
        assert_eq!(fl.fl_deferred_neighbor(a), None);
    }

    #[test]
    fn arena_neighbor_drain_grow_in_place() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, off) = r.arena_alloc_managed(arena, 64, 8)
            .unwrap();
        let (n, _noff) = r.arena_alloc_managed(arena, 512, 8)
            .unwrap();
        r.manager.write(h, 0, b"phase8-data").unwrap();
        r.arena_defer_return(arena, n).unwrap();
        // 邻块延迟挡原地增长 (phase7 面), 排空后原地扩
        assert!(!r.freelist.fl_can_grow_in_place(off, 512));
        let (new_off, old_occ, new_occ, moved, drained) =
            r.arena_realloc_after_deferred_neighbor(arena, h, 512)
                .unwrap();
        assert_eq!((new_off, old_occ, new_occ, moved, drained),
                   (off, 64, 512, false, true));
        assert_eq!(r.manager.read(h, 0, 11).unwrap(),
                   b"phase8-data".to_vec());
        // 邻块已排空: 句柄收尾字节 0, arena 归还只剩 h
        assert_eq!(r.free_managed(n), Ok(0));
        assert_eq!(r.arena_return_managed(arena), Ok((1, 512)));
    }

    #[test]
    fn arena_neighbor_insufficient_not_drained() {
        let mut r = ManagedRegion::new(1024).unwrap();
        let arena = r.begin_managed_arena();
        let (h, _off) = r.arena_alloc_managed(arena, 64, 8)
            .unwrap();
        let (n, _noff) = r.arena_alloc_managed(arena, 64, 8)
            .unwrap();
        // size class 2 的幂: filler 占 512, 尾空闲 384 < 512
        let (_f, _) = r.alloc_managed(512, 8).unwrap();
        r.arena_defer_return(arena, n).unwrap();
        // 排空邻块仍装不下 512 且无处搬移: OverCap 且邻块
        // 延迟登记原样保留不半改
        assert_eq!(r.arena_realloc_after_deferred_neighbor(
                       arena, h, 512),
                   Err(MemError::OverCap));
        assert_eq!(r.freelist.external_fragmentation()
                       .deferred_count, 1);
        assert_eq!(r.offset_of(n), Some(64));
    }

    #[test]
    fn arena_neighbor_borrow_blocked_not_drained() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, _off) = r.arena_alloc_managed(arena, 64, 8)
            .unwrap();
        let (n, _noff) = r.arena_alloc_managed(arena, 512, 8)
            .unwrap();
        r.arena_defer_return(arena, n).unwrap();
        let s = r.arena_borrow_shared(arena, h).unwrap();
        assert_eq!(r.arena_realloc_after_deferred_neighbor(
                       arena, h, 512),
                   Err(MemError::BorrowConflict));
        // 校验先行失败不排空邻块
        assert_eq!(r.freelist.external_fragmentation()
                       .deferred_count, 1);
        r.manager.end_borrow(s).unwrap();
        // 非成员/未知 arena 具名
        let (other, _) = r.alloc_managed(64, 8).unwrap();
        assert_eq!(r.arena_realloc_after_deferred_neighbor(
                       arena, other, 512),
                   Err(MemError::UnknownHandle));
        assert_eq!(r.arena_realloc_after_deferred_neighbor(
                       999, h, 512),
                   Err(MemError::ArenaUnknown));
    }

    #[test]
    fn arena_defer_all_split_accounting() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (a, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        let (b, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        let (c, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        let (d, _) = r.arena_alloc_managed(arena, 64, 8).unwrap();
        r.arena_defer_return(arena, c).unwrap();
        r.free_managed(d).unwrap();
        let s = r.arena_borrow_shared(arena, b).unwrap();
        let rep = r.arena_defer_all(arena).unwrap();
        assert_eq!((rep.members, rep.deferred_now,
                    rep.already_deferred, rep.blocked,
                    rep.skipped), (4, 1, 1, 1, 1));
        assert_eq!(r.arena_defer_all(999),
                   Err(MemError::ArenaUnknown));
        r.manager.end_borrow(s).unwrap();
        // 借用解除后再批量: b 新延迟, a/c 已延迟
        let rep2 = r.arena_defer_all(arena).unwrap();
        assert_eq!((rep2.deferred_now, rep2.already_deferred,
                    rep2.blocked), (1, 2, 0));
        let _ = a;
    }

    #[test]
    fn arena_pressure_split_accounting() {
        let mut r = ManagedRegion::new(4096).unwrap();
        let arena = r.begin_managed_arena();
        let (h, _) = r.arena_alloc_managed(arena, 2048, 8)
            .unwrap();
        let (other, _) = r.alloc_managed(1024, 8).unwrap();
        r.arena_defer_return(arena, h).unwrap();
        r.defer_return(other).unwrap();
        // 坏阈值/未知 arena 先拒不排空
        let bad = GradedThresholds { level1_below: 10,
            level2_below: 20, level3_below: 5,
            frag_bump_permille: 500 };
        assert_eq!(r.arena_pressure_split(arena, bad),
                   Err(MemError::BadThreshold));
        assert_eq!(r.arena_pressure_split(999,
                   GradedThresholds::default()),
                   Err(MemError::ArenaUnknown));
        assert_eq!(r.freelist.external_fragmentation()
                       .deferred_count, 2);
        // 空闲 1024/4096=250 permille level1 排 1 件 (FIFO h)
        let rep = r.arena_pressure_split(
            arena, GradedThresholds::default()).unwrap();
        assert_eq!(rep.arena.graded.drained_count, 1);
        assert_eq!(rep.arena.arena_deferred_left, 0);
        assert_eq!(rep.other_deferred_left, 1);
        assert_eq!(rep.total_deferred_left, 1);
        assert_eq!(rep.arena.arena_deferred_left
                   + rep.other_deferred_left,
                   rep.total_deferred_left);
    }

}
