/* uk_ukl_tag.inc — .ukl tag 注册表 + 异常边 + 验证器类型层 + 燃料上界
 * (第七阶段切片 B, 承 UKL-FREEZE-phase6.md 阻断 ②B3/B4 ③F1)
 *
 * 第八阶段切片 A 已接入出厂运行时: ukernel.c 在 uk_ukl.inc 后
 * include 本文件; uk_kernel 持 handler 表 + 燃料证书; 加载期
 * (uk_load_program 与 EXEC stage2 共用 uk_ukl_load_module) 解析
 * .handler/.fuelcert、汇编器导出标签表解析 label->pc、类型验证
 * (带头 strict error 即 rc=126 不执行, legacy 无头 audit 不拦)、
 * 证书校验 (bound 须 <= 燃料预算); VM trap 点 (call/push 栈溢出、
 * pop 空栈、load/store/loadw/storew 访存故障) 走 dispatch 命中
 * handler 继续执行, 未命中维持原 exitcode (125 / 128+sig)。
 * .handler/.fuelcert 须头 features bit2 协商声明, 无头 legacy 或
 * 未声明 bit2 出现指令 fail-closed 拒绝; 未知 tag/不可捕获 tag/
 * 未知键/重复/越界/未知 label/歧义区间一律加载拒绝 rc=126。
 * 燃料/步数/验证/头/坏 opcode 永不可捕获 (注册表 catchable=0,
 * 解析期与 dispatch 双重拒绝), 防 handler 绕过计量或加载门;
 * handler 自捕获环由不可捕获燃料 trap 兜底终止。宿主信号路径
 * uk_guest_fault (A64) 不动, .ukl handler 只覆盖 VM trap 点。
 * 冻结判定仍 FREEZE-PARTIAL (真机校准/legacy 迁移债/真机证据
 * 未清), 不得宣称 ABI 已冻结。
 *
 * Handler 语法 (文本 ABI 面, 可多行, 位置不限于首行):
 *   .handler tag=stack_overflow from=<label|pc:N> to=<label|pc:N> \
 *            target=<label|pc:N>
 *   from/to 省略 = 全模块 [0,ncode); 区间 [from,to)。同 tag 区间可
 *   嵌套 (dispatch 取最小区间), 部分重叠而互不包含 = 歧义拒绝。
 *   target 可在自身区间内 (全局 handler 必然如此): handler 代码
 *   自身再抛同 tag 会重新 dispatch, 由不可捕获的燃料 trap 兜底
 *   终止; 燃料上界分析对自捕获环报 UNBOUNDED, 不冒充有界。
 *   捕获时 payload: r0=tag id, r1=故障 pc, r2=aux (栈深/访存地址),
 *   其余寄存器与 r14 保持故障点值, 栈深保持故障点值 (失败的
 *   push/call 未入栈, 空 pop 未出栈)。r0/r1/r2 被覆盖是 ABI 的
 *   一部分, handler 不得假设其保留。
 *
 * 类型层 (F1): 抽象解释 (worklist 不动点 + widening), 每 pc 状态 =
 *   16 寄存器类型 {INT,CAP,FLAGS,TOP} + 无符号区间 [lo,hi] +
 *   常量集 (第十一阶段: 每寄存器/抽象栈槽至多 4 个精确值, join 取
 *   并集、算术取像集、条件边按关系过滤; 超 4 值 widen 未知集,
 *   n=0 即未知不冒充。分支 join 多值 cap 集 {172,1030} 由此可证,
 *   清第十阶段登记的类型层精度残量; load/call/syscall 返回派生
 *   仍未知集保守拒绝) +
 *   栈深区间 [slo,shi] (上限 256, 257=可能溢出哨兵) + 抽象栈槽位
 *   (第十阶段: 精确深度 <=64 逐槽类型/区间, pop 恢复 CAP/单点;
 *   异深度 join/超深/call 返回 widen 未知栈 pop 回 TOP) + 最近 cmp
 *   操作数 (供条件跳转区间精化)。边含 fallthrough/跳转/条件双边/
 *   call 目标边 + call 返回边 (全寄存器 clobber, caller-saved ABI)/
 *   异常边 (故障 pc -> handler, payload 类型入状态)。ret 无出边
 *   (返回由 call 返回边建模); 前提是栈纪律 (callee 不弹返回地址),
 *   栈深区间检查即为此前提的静态证据, 非证明时严格模式拒绝。
 *   syscall 前提: uk_sys 只写 r0 (r8 等恢复原值, 见 ukernel.c
 *   uk_sys_inner 的 save/restore), 故 transfer 只 clobber r0。
 *   @sym 地址汇编后与整数常量不可区分, 故无 PTR 类型: 访存基址
 *   只拒 CAP/FLAGS 误用, 不证明地址在界内 (访存故障仍走 tag)。
 *   第十二阶段: 区间能力证明 (集 widen 后窄区间逐值全登记可证
 *   syscall, 全未登记判确定未登记, 混合/过宽仍 cap_unknown) +
 *   常量集 x 常量集关系精化 (cmp 双多值集条件边存在性过滤双侧,
 *   无满足对的边不可行剪除; cmp r,r 自比较不剪边, 保持 join
 *   双边可行抽象) + 需求集推断/审计 API (uk_ukl_infer_demand/
 *   uk_ukl_audit_demand, legacy 迁移债工具面; 加载路径接线待
 *   集成者, 不冒充运行时已强制)。
 *   第十三阶段: 区间算术精化 (OR/XOR 常量不交位精确平移区间,
 *   AND 强制位下界, SHL/SHR 区间移位, ADD/SUB 全回绕区间,
 *   DIV 下界; load 派生掩码选择器 andi/ori 由此可证 syscall,
 *   此前 OR 区间上界全宽必 cap_unknown) + 需求头生成 API
 *   (uk_ukl_demand_header/uk_ukl_infer_demand_header: 推断需求
 *   生成 caps= 迁移头, unknown/溢出/缓冲不足 fail-closed 拒绝
 *   生成不完整头; 运行时接受无头 legacy 不变, 语料回写裁决
 *   仍在集成者, 不冒充迁移债清零)。
 *   第十四阶段: 已知位 (known-bits) 域 (每寄存器/抽象栈槽
 *   kones/kzeros 已知 1/0 位, join 取交、AND/OR/XOR 精确传播、
 *   ADD/SUB 逐位进位/借位可能性、移位/幂二除模、常量集/区间
 *   派生合并; syscall 处自由位 <=8 枚举全部可能值逐值查登记,
 *   稀疏掩码选择器 load/andi 8/ori 214 -> {214,222} 由此可证,
 *   此前区间 [214,222] 混合登记必 cap_unknown; 需求推断同枚举
 *   展开、燃料证书成本取枚举最大档与区间档小者) + 需求头含
 *   未登记能力 fail-closed 拒绝生成 (生成头会被 check_granted
 *   加载拒绝, 不冒充可迁移) + 需求审计一站式 API
 *   (uk_ukl_audit_module_demand: 推断+审计单调用, 供加载接线;
 *   运行时接线/语料回写仍在集成者)。
 *   第十五阶段: 已知位条件边枚举精化 (cmp 一侧单点、另一侧
 *   自由位 <=8 且无常量集时, 枚举已知位可能值 ∩ 区间逐值按
 *   边关系 (有符号) 过滤: 空集判边不可行, 否则收紧区间/
 *   已知位并在保留值 <=4 时物化常量集; 稀疏混合集
 *   {214,246} 经 cmp 214 的 NE 边由此精化为单点 246、再
 *   addi -24 得 222 可证 syscall, 此前 NE 边只收区间下界
 *   [215,246] 必 cap_unknown。枚举集是实际值集过近似, 过滤
 *   后仍为过近似, sound; 自由位 >8/冲突回退旧区间精化不
 *   冒充。双侧多值集 (一侧常量集一侧已知位) 仍未精化登记)。
 *   第十六阶段: 常量集 x 已知位双侧条件边精化 (cmp 一侧
 *   常量集 <=4、另一侧无常量集且自由位 <=8 时, 枚举已知位
 *   可能值 ∩ 区间与常量集逐对按边关系存在性过滤双侧:
 *   任一侧过滤为空判边不可行, 已知位侧收紧包络/已知位并在
 *   保留值 <=4 时物化常量集, 常量集侧同步过滤; r8
 *   {214,246} (已知位) cmp r9 {215,222} (常量集) 的 LT 边
 *   由此精化 214、GE 边精化 246->222 可证 syscall, 此前
 *   双侧均非单点整边不精化必 cap_unknown。枚举集过近似
 *   存在性过滤 sound; 自由位 >8/冲突回退旧路径不冒充。
 *   双侧均无常量集的已知位 x 已知位仍未精化登记)。
 *   第十七阶段: 已知位 x 已知位双侧条件边精化 (cmp 双侧均
 *   无常量集、各自自由位 <=8 且自由位总和 <=12 时, 枚举
 *   双侧可能值 ∩ 各自区间逐对按边关系存在性过滤双侧:
 *   任一侧过滤为空判边不可行, 双侧收紧包络/已知位并在
 *   保留值 <=4 时物化常量集; r8 {214,246} cmp r9
 *   {215,223} 的 LT 边由此精化 214、GE 边精化 246->222
 *   可证 syscall, 此前双侧已知位整边不精化必 cap_unknown。
 *   枚举集双侧均为实际值集过近似, 存在性过滤 sound;
 *   自由位总和 >12/冲突/区间空回退旧路径不冒充, 总和上限
 *   把逐边枚举封顶 4096 对防验证期组合爆炸)。
 *   第十八阶段: 区间 x 区间双侧条件边精化 (cmp 双侧均无
 *   常量集且已知位双侧精化不可用 (单侧自由位 >8 或总和
 *   >12) 时, 按边关系解析收紧双侧区间: 序关系仅双侧同
 *   符号半区 (同 <2^31 或同 >=2^31, 有符号序=无符号序)
 *   时收紧, EQ 取交集、NE 削单点端点不限半区; 无满足对
 *   判边不可行。r8 [1024,1535] (load/andi 511/addi 1024,
 *   自由位 9) cmp r9 [1028,1035] 的 LT 边由此收紧 r8
 *   [1024,1034] 全登记可证 syscall, 此前自由位 >8 整边
 *   不精化必 cap_unknown。区间为实际值集过近似, 解析
 *   收紧后仍含全部实际边值, sound; 跨符号半区序关系/
 *   区间空回退旧路径不冒充。常量集 x 区间 (已知位自由
 *   位 >8) 仍未精化登记)。
 *
 * 燃料上界 (F1): 两条 sound 路径, 前提均为成本表 v2 逐指令
 *   成本 ∈ [1,8192] 且执行前扣费 (uk_ukl.inc)。
 *   (a) uk_ukl_fuel_bound: 无环 CFG (含异常边, ret 边至全部 call
 *       返回点) 最长路径 = 任意执行轨迹成本上界; 可达环返回
 *       UNBOUNDED (一般循环上界不可判定, 不冒充有界)。
 *   (b) uk_ukl_fuel_cert_check: 势函数证书 Φ(pc,rK)=base[pc]+
 *       coef*rK (单计数寄存器仿射势), 逐边验证
 *       Φ(pc) >= cost(pc)+Φ(succ) (计数器写操作按 delta/常量/
 *       区间关系验证, 区间来自类型层 AI), 则总扣费 <= Φ(入口)。
 *       倒计时循环可用此证明; 证书由工具/作者提供, 验证器不信任
 *       其来源。coef=0 退化为无环势函数。
 *   循环程序另有预算界: charged <= fuel 预算恒成立 (扣费不变式),
 *   且每指令成本 >=1 故步数 <= 预算; 这是 trap 界不是静态上界。
 *
 * 燃料证书语法 (文本 ABI 面, 须 bit2, 可多行续接 base):
 *   .fuelcert counter=r1 coef=4 base=4005,4004,3,2,1,4,1
 *   .fuelcert base=<更多 base 值>   (续接行只许 base=)
 *   base 个数须与 ncode 恰等 (逐 pc 势函数 base[pc]); counter
 *   r0..r15, coef 0..2^20, base 值 <=2^60。未知键/重复键/畸形值/
 *   个数不符/证书不成立/bound 超燃料预算一律加载拒绝 rc=126。
 *   syscall 成本上界按类型层 AI 已知 r8 单点精确取登记档, 未知
 *   按封顶 8192 (sound, 不低估)。coef=0 即无环势函数证书。
 */
#ifndef UK_UKL_TAG_INC
#define UK_UKL_TAG_INC

#ifndef UK_UKL_INC
#error "uk_ukl_tag.inc requires uk_ukl.inc included first"
#endif

#define UK_UKL_TAG_UNUSED __attribute__((unused))
#define UK_UKL_MAX_HANDLERS 64
#define UK_UKL_STACK_MAX 256
/* 第十阶段: 抽象栈槽位上限 (与 ukl_migrate.py MAX_ABSTRACT_STACK 同值)。
 * 精确深度 <=64 时逐槽跟踪类型/区间, pop 可恢复 CAP/单点值;
 * 异深度 join/超深/call 返回 widen 为未知栈, pop 回 TOP 保守。 */
#define UK_UKL_ASTACK_MAX 64
/* 第十一阶段: 常量集上限。join/像集超此值 widen 未知集 (n=0),
 * syscall 处回 cap_unknown 保守拒绝, 不以区间冒充多值集。 */
#define UK_UKL_CSET_MAX 4
#define UK_UKL_VERIFY_MAX_NCODE (1u << 20)

/* ---- B3: tag 注册表 ---- */
enum {
    UK_TAG_NONE = 0,
    UK_TAG_FUEL_EXHAUSTED = 1,   /* exit 124, 不可捕获: 防绕过计量 */
    UK_TAG_STEP_LIMIT = 2,       /* exit 124, 不可捕获 */
    UK_TAG_STACK_OVERFLOW = 3,   /* exit 125, call/push 栈满 */
    UK_TAG_STACK_UNDERFLOW = 4,  /* exit 125, 空 pop */
    UK_TAG_MEM_FAULT_SEGV = 5,   /* exit 139 = 128+11 */
    UK_TAG_MEM_FAULT_BUS = 6,    /* exit 135 = 128+7 */
    UK_TAG_VERIFY_REJECT = 7,    /* exit 126, 加载期不可捕获 */
    UK_TAG_HEADER_REJECT = 8,    /* exit 126, 加载期不可捕获 */
    UK_TAG_CAP_LOAD_REJECT = 9,  /* exit 126, 加载期不可捕获 */
    UK_TAG_BAD_OPCODE = 10,      /* exit 127, 防御, 不可捕获 */
    UK_TAG_ASSEMBLE_ERROR = 11,  /* exit 2, 加载期不可捕获 */
    UK_TAG_CAP_DENIED = 12       /* 事件非 trap: r0=-ENOSYS 返回 */
};
#define UK_UKL_TAG_KIND_TRAP 0        /* 执行期 trap */
#define UK_UKL_TAG_KIND_LOAD 1        /* 加载期拒绝 */
#define UK_UKL_TAG_KIND_EVENT 2       /* 定义的非 trap 事件 */

typedef struct {
    uint32_t id;
    const char *name;
    int exitcode;        /* 未捕获时进程退出码; EVENT 为 0 */
    int catchable;
    int kind;
    const char *aux;     /* payload r2 含义 */
} uk_ukl_tagdef;

static const uk_ukl_tagdef uk_ukl_tags[] UK_UKL_TAG_UNUSED = {
    {UK_TAG_FUEL_EXHAUSTED, "fuel_exhausted", 124, 0, UK_UKL_TAG_KIND_TRAP, "trap_cost"},
    {UK_TAG_STEP_LIMIT, "step_limit", 124, 0, UK_UKL_TAG_KIND_TRAP, "steps"},
    {UK_TAG_STACK_OVERFLOW, "stack_overflow", 125, 1, UK_UKL_TAG_KIND_TRAP, "sp"},
    {UK_TAG_STACK_UNDERFLOW, "stack_underflow", 125, 1, UK_UKL_TAG_KIND_TRAP, "sp"},
    {UK_TAG_MEM_FAULT_SEGV, "mem_fault_segv", 139, 1, UK_UKL_TAG_KIND_TRAP, "addr"},
    {UK_TAG_MEM_FAULT_BUS, "mem_fault_bus", 135, 1, UK_UKL_TAG_KIND_TRAP, "addr"},
    {UK_TAG_VERIFY_REJECT, "verify_reject", 126, 0, UK_UKL_TAG_KIND_LOAD, "pc"},
    {UK_TAG_HEADER_REJECT, "header_reject", 126, 0, UK_UKL_TAG_KIND_LOAD, "0"},
    {UK_TAG_CAP_LOAD_REJECT, "cap_load_reject", 126, 0, UK_UKL_TAG_KIND_LOAD, "cap"},
    {UK_TAG_BAD_OPCODE, "bad_opcode", 127, 0, UK_UKL_TAG_KIND_TRAP, "opcode"},
    {UK_TAG_ASSEMBLE_ERROR, "assemble_error", 2, 0, UK_UKL_TAG_KIND_LOAD, "line"},
    {UK_TAG_CAP_DENIED, "cap_denied", 0, 0, UK_UKL_TAG_KIND_EVENT, "cap"},
};
#define UK_UKL_NTAGS (sizeof(uk_ukl_tags) / sizeof(uk_ukl_tags[0]))

static const uk_ukl_tagdef *uk_ukl_tag_by_id(uint32_t id) UK_UKL_TAG_UNUSED;
static const uk_ukl_tagdef *uk_ukl_tag_by_id(uint32_t id) {
    size_t i;
    for (i = 0; i < UK_UKL_NTAGS; i++)
        if (uk_ukl_tags[i].id == id) return &uk_ukl_tags[i];
    return NULL;
}
static const uk_ukl_tagdef *uk_ukl_tag_by_name(const char *name) UK_UKL_TAG_UNUSED;
static const uk_ukl_tagdef *uk_ukl_tag_by_name(const char *name) {
    size_t i;
    for (i = 0; i < UK_UKL_NTAGS; i++)
        if (!strcmp(uk_ukl_tags[i].name, name)) return &uk_ukl_tags[i];
    return NULL;
}

/* opcode 编号与 ukernel.c OPS 枚举序一致 (0..36)。 */
enum {
    UK_OP_NOP, UK_OP_LOADI, UK_OP_MOV, UK_OP_ADD, UK_OP_SUB, UK_OP_MUL,
    UK_OP_AND, UK_OP_OR, UK_OP_XOR, UK_OP_SHL, UK_OP_SHR, UK_OP_DIV,
    UK_OP_MOD, UK_OP_ADDI, UK_OP_SUBI, UK_OP_MULI, UK_OP_DIVI, UK_OP_MODI,
    UK_OP_ANDI, UK_OP_ORI, UK_OP_XORI, UK_OP_CMP, UK_OP_JMP, UK_OP_JZ,
    UK_OP_JNZ, UK_OP_JG, UK_OP_JL, UK_OP_CALL, UK_OP_RET, UK_OP_PUSH,
    UK_OP_POP, UK_OP_LOAD, UK_OP_STORE, UK_OP_LOADW, UK_OP_STOREW,
    UK_OP_SYSCALL, UK_OP_HALT, UK_OP_MAX
};
/* 操作数 form, 与 ukernel.c ukl_verify 的 form 表逐项一致 (门禁断言):
 * 0=无 1=rA,imm 2=rA,rB 3=rA,rB,rC 4=rA,rB,imm 5=label 6=imm 7=rA */
static const uint8_t uk_ukl_op_form[UK_OP_MAX] UK_UKL_TAG_UNUSED = {
    0,1,2,3,3,3,3,3,3,3,3,3,3, 4,4,4,4,4,4,4,4,2,5,5,5,5,5,
    5,0,7,7,4,4,4,4,0,6
};

/* 指令可抛的 catchable tag 掩码 (bit = 1<<tag_id)。燃料/步数对每条
 * 指令都成立但不可捕获, 不入掩码 (无异常边, 由预算界覆盖)。
 * div/mod 除零在 VM 定义为结果 0, ret 空栈定义为正常退出 0,
 * syscall 未声明能力定义为 -ENOSYS: 均为定义语义, 不是 trap。 */
static uint32_t uk_ukl_op_trap_mask(uint32_t op) UK_UKL_TAG_UNUSED;
static uint32_t uk_ukl_op_trap_mask(uint32_t op) {
    switch (op) {
    case UK_OP_CALL: case UK_OP_PUSH:
        return 1u << UK_TAG_STACK_OVERFLOW;
    case UK_OP_POP:
        return 1u << UK_TAG_STACK_UNDERFLOW;
    case UK_OP_LOAD: case UK_OP_STORE:
    case UK_OP_LOADW: case UK_OP_STOREW:
        return (1u << UK_TAG_MEM_FAULT_SEGV) | (1u << UK_TAG_MEM_FAULT_BUS);
    default:
        return 0;
    }
}

/* 指令实际写的目的寄存器, -1 = 不写 (cmp 写 r14, syscall 写 r0;
 * store/push 的 a 是源寄存器不是目的)。 */
static int uk_ukl_dest_reg(uint32_t op, uint32_t a) {
    switch (op) {
    case UK_OP_LOADI: case UK_OP_MOV:
    case UK_OP_ADD: case UK_OP_SUB: case UK_OP_MUL: case UK_OP_AND:
    case UK_OP_OR: case UK_OP_XOR: case UK_OP_SHL: case UK_OP_SHR:
    case UK_OP_DIV: case UK_OP_MOD:
    case UK_OP_ADDI: case UK_OP_SUBI: case UK_OP_MULI: case UK_OP_DIVI:
    case UK_OP_MODI: case UK_OP_ANDI: case UK_OP_ORI: case UK_OP_XORI:
    case UK_OP_POP: case UK_OP_LOAD: case UK_OP_LOADW:
        return (int)a;
    case UK_OP_CMP: return 14;
    case UK_OP_SYSCALL: return 0;
    default: return -1;
    }
}

/* ---- B4: handler 表 ---- */
typedef struct {
    uint32_t tag_id;
    uint32_t from, to, target;      /* 解析后 pc; to 可为 ncode */
    int resolved;
    char from_label[64], to_label[64], target_label[64]; /* 空=pc 形式/缺省 */
    int has_from, has_to;
} uk_ukl_handler;

typedef struct {
    uk_ukl_handler h[UK_UKL_MAX_HANDLERS];
    uint32_t n;
} uk_ukl_handler_table;

typedef struct { const char *name; uint32_t pc; } uk_ukl_label;

static int uk_ukl_tag_reject(char *err, size_t cap, const char *what,
                             const char *detail) {
    if (err && cap)
        snprintf(err, cap, "ukl handler reject: %.120s %.120s", what,
                 detail ? detail : "");
    return -1;
}

static int uk_ukl_is_handler_line(const char *s) UK_UKL_TAG_UNUSED;
static int uk_ukl_is_handler_line(const char *s) {
    while (*s == ' ' || *s == '\t') s++;
    return !strncmp(s, ".handler", 8) &&
           (s[8] == ' ' || s[8] == '\t' || s[8] == '\r' || s[8] == 0);
}
static int uk_ukl_is_fuelcert_line(const char *s) UK_UKL_TAG_UNUSED;
static int uk_ukl_is_fuelcert_line(const char *s) {
    while (*s == ' ' || *s == '\t') s++;
    return !strncmp(s, ".fuelcert", 9) &&
           (s[9] == ' ' || s[9] == '\t' || s[9] == '\r' || s[9] == 0);
}

/* 解析 .handler 行。tag 必须已登记且 catchable; 未知键/重复键/缺
 * tag 或 target 一律 fail-closed。label 形式留待 resolve。 */
static int uk_ukl_parse_handlers(const char *text, uk_ukl_handler_table *t,
                                 char *err, size_t errcap) UK_UKL_TAG_UNUSED;
static int uk_ukl_parse_handlers(const char *text, uk_ukl_handler_table *t,
                                 char *err, size_t errcap) {
    const char *p = text;
    memset(t, 0, sizeof(*t));
    if (err && errcap) err[0] = 0;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024];
        char *s, *semi;
        if (len >= sizeof(line))
            return uk_ukl_tag_reject(err, errcap, "line too long", "");
        memcpy(line, p, len); line[len] = 0;
        p = eol ? eol + 1 : p + len;
        s = line;
        while (*s == ' ' || *s == '\t' || *s == '\r') s++;
        semi = strchr(s, ';'); if (semi) *semi = 0;
        if (!uk_ukl_is_handler_line(s)) continue;
        if (t->n >= UK_UKL_MAX_HANDLERS)
            return uk_ukl_tag_reject(err, errcap, "too many handlers", s);
        {
            uk_ukl_handler *h = &t->h[t->n];
            char *tok, *save = NULL;
            int have_tag = 0, have_target = 0;
            memset(h, 0, sizeof(*h));
            tok = strtok_r(s + 8, " \t\r", &save);
            for (; tok; tok = strtok_r(NULL, " \t\r", &save)) {
                char *eq = strchr(tok, '=');
                char *val;
                if (!eq || eq == tok)
                    return uk_ukl_tag_reject(err, errcap,
                                             "malformed handler field", tok);
                *eq = 0; val = eq + 1;
                if (!*val)
                    return uk_ukl_tag_reject(err, errcap,
                                             "empty handler value", tok);
                if (!strcmp(tok, "tag")) {
                    const uk_ukl_tagdef *d;
                    if (have_tag)
                        return uk_ukl_tag_reject(err, errcap,
                                                 "duplicate field", tok);
                    have_tag = 1;
                    d = uk_ukl_tag_by_name(val);
                    if (!d)
                        return uk_ukl_tag_reject(err, errcap,
                                                 "unknown tag", val);
                    if (!d->catchable)
                        return uk_ukl_tag_reject(err, errcap,
                                                 "tag not catchable", val);
                    h->tag_id = d->id;
                } else if (!strcmp(tok, "from") || !strcmp(tok, "to") ||
                           !strcmp(tok, "target")) {
                    char *lab = !strcmp(tok, "from") ? h->from_label :
                                !strcmp(tok, "to") ? h->to_label :
                                                     h->target_label;
                    uint32_t *pcv = !strcmp(tok, "from") ? &h->from :
                                    !strcmp(tok, "to") ? &h->to : &h->target;
                    int *has = !strcmp(tok, "from") ? &h->has_from :
                               !strcmp(tok, "to") ? &h->has_to : &have_target;
                    if (*has)
                        return uk_ukl_tag_reject(err, errcap,
                                                 "duplicate field", tok);
                    *has = 1;
                    if (!strncmp(val, "pc:", 3)) {
                        char *end;
                        unsigned long v = strtoul(val + 3, &end, 0);
                        if (end == val + 3 || *end || v > (1ul << 24))
                            return uk_ukl_tag_reject(err, errcap,
                                                     "bad handler pc", val);
                        *pcv = (uint32_t)v;
                    } else {
                        if (strlen(val) >= 64)
                            return uk_ukl_tag_reject(err, errcap,
                                                     "handler label too long",
                                                     val);
                        snprintf(lab, 64, "%s", val);
                    }
                } else {
                    return uk_ukl_tag_reject(err, errcap,
                                             "unknown handler field", tok);
                }
            }
            if (!have_tag || !have_target)
                return uk_ukl_tag_reject(err, errcap,
                                         "handler missing tag/target", s);
            t->n++;
        }
    }
    return 0;
}

static int uk_ukl_resolve_one(char *label, uint32_t *pc,
                              const uk_ukl_label *labels, uint32_t nlabels,
                              char *err, size_t errcap) {
    uint32_t i;
    if (!label[0]) return 0;    /* pc 形式已填 */
    for (i = 0; i < nlabels; i++)
        if (!strcmp(labels[i].name, label)) { *pc = labels[i].pc; return 0; }
    return uk_ukl_tag_reject(err, errcap, "unknown handler label", label);
}

/* label->pc 解析 + 区间界检查。from 缺省 0, to 缺省 ncode。 */
static int uk_ukl_resolve_handlers(uk_ukl_handler_table *t,
                                   const uk_ukl_label *labels,
                                   uint32_t nlabels, uint32_t ncode,
                                   char *err, size_t errcap) UK_UKL_TAG_UNUSED;
static int uk_ukl_resolve_handlers(uk_ukl_handler_table *t,
                                   const uk_ukl_label *labels,
                                   uint32_t nlabels, uint32_t ncode,
                                   char *err, size_t errcap) {
    uint32_t i;
    for (i = 0; i < t->n; i++) {
        uk_ukl_handler *h = &t->h[i];
        if (uk_ukl_resolve_one(h->from_label, &h->from, labels, nlabels,
                               err, errcap) ||
            uk_ukl_resolve_one(h->to_label, &h->to, labels, nlabels,
                               err, errcap) ||
            uk_ukl_resolve_one(h->target_label, &h->target, labels,
                               nlabels, err, errcap))
            return -1;
        if (!h->has_from) h->from = 0;
        if (!h->has_to) h->to = ncode;
        if (h->from >= h->to || h->to > ncode || h->target >= ncode) {
            char b[96];
            snprintf(b, sizeof(b), "from=%u to=%u target=%u ncode=%u",
                     h->from, h->to, h->target, ncode);
            return uk_ukl_tag_reject(err, errcap,
                                     "handler range/target out of bounds", b);
        }
        h->resolved = 1;
    }
    /* 同 tag 区间歧义: 部分重叠且互不包含 -> dispatch 不确定, 拒绝。
     * 嵌套与不交合法; 完全相同区间同 tag 不同 target 亦歧义。 */
    for (i = 0; i < t->n; i++) {
        uint32_t j;
        for (j = i + 1; j < t->n; j++) {
            const uk_ukl_handler *a = &t->h[i], *b = &t->h[j];
            int overlap, a_in_b, b_in_a;
            if (a->tag_id != b->tag_id) continue;
            overlap = a->from < b->to && b->from < a->to;
            if (!overlap) continue;
            a_in_b = b->from <= a->from && a->to <= b->to;
            b_in_a = a->from <= b->from && b->to <= a->to;
            if (a_in_b && b_in_a && a->target != b->target)
                return uk_ukl_tag_reject(err, errcap,
                    "ambiguous handlers (same range, different target)",
                    uk_ukl_tag_by_id(a->tag_id)->name);
            if (!a_in_b && !b_in_a)
                return uk_ukl_tag_reject(err, errcap,
                    "ambiguous handlers (partially overlapping ranges)",
                    uk_ukl_tag_by_id(a->tag_id)->name);
        }
    }
    return 0;
}

/* dispatch: 命中返回 1 并填 target (最小包含区间); 未命中 0。
 * 不可捕获 tag 恒未命中 (防御纵深, 解析期已拒)。 */
static int uk_ukl_tag_dispatch(const uk_ukl_handler_table *t, uint32_t tag_id,
                               uint32_t pc, uint32_t *target) UK_UKL_TAG_UNUSED;
static int uk_ukl_tag_dispatch(const uk_ukl_handler_table *t, uint32_t tag_id,
                               uint32_t pc, uint32_t *target) {
    const uk_ukl_tagdef *d = uk_ukl_tag_by_id(tag_id);
    uint32_t i, best = 0xffffffffu;
    int found = 0;
    if (!d || !d->catchable || !t) return 0;
    for (i = 0; i < t->n; i++) {
        const uk_ukl_handler *h = &t->h[i];
        if (!h->resolved || h->tag_id != tag_id) continue;
        if (pc >= h->from && pc < h->to && h->to - h->from < best) {
            best = h->to - h->from;
            *target = h->target;
            found = 1;
        }
    }
    return found;
}

static void uk_ukl_tag_payload(uint32_t regs[16], uint32_t tag_id,
                               uint32_t pc, uint32_t aux) UK_UKL_TAG_UNUSED;
static void uk_ukl_tag_payload(uint32_t regs[16], uint32_t tag_id,
                               uint32_t pc, uint32_t aux) {
    regs[0] = tag_id;
    regs[1] = pc;
    regs[2] = aux;
}

/* ---- CFG 边枚举 ---- */
enum {
    UK_EDGE_FALL, UK_EDGE_JUMP, UK_EDGE_COND_TAKEN, UK_EDGE_COND_FALL,
    UK_EDGE_CALL_TARGET, UK_EDGE_CALL_FALL, UK_EDGE_RET_SITE, UK_EDGE_EXC
};
#define UK_EDGE_MODE_AI 0     /* call 返回边 clobber; ret 无出边 */
#define UK_EDGE_MODE_TRACE 1  /* 轨迹边: ret 至 call 返回点; 无 call 返回边 */

/* 第 k 条出边。返回 1 并填 succ/kind/tag (EXC 时 tag=tag_id), 无则 0。 */
static int uk_ukl_succ(const uint32_t *code, uint32_t ncode,
                       const uk_ukl_handler_table *handlers, uint32_t pc,
                       int mode, uint32_t k, uint32_t *succ, int *kind,
                       uint32_t *tag) {
    uint32_t w0 = code[2 * pc];
    int32_t imm = (int32_t)code[2 * pc + 1];
    uint32_t op = w0 & 0xff;
    uint32_t idx = 0;
    *tag = 0;
#define UK_EMIT(s_, k_) do { \
        if (idx == k) { *succ = (s_); *kind = (k_); return 1; } idx++; \
    } while (0)
    switch (op) {
    case UK_OP_HALT:
        break;
    case UK_OP_JMP:
        UK_EMIT((uint32_t)imm, UK_EDGE_JUMP);
        break;
    case UK_OP_JZ: case UK_OP_JNZ: case UK_OP_JG: case UK_OP_JL:
        UK_EMIT((uint32_t)imm, UK_EDGE_COND_TAKEN);
        if (pc + 1 < ncode) UK_EMIT(pc + 1, UK_EDGE_COND_FALL);
        break;
    case UK_OP_CALL:
        UK_EMIT((uint32_t)imm, UK_EDGE_CALL_TARGET);
        if (mode == UK_EDGE_MODE_AI && pc + 1 < ncode)
            UK_EMIT(pc + 1, UK_EDGE_CALL_FALL);
        break;
    case UK_OP_RET:
        if (mode == UK_EDGE_MODE_TRACE) {
            uint32_t i;
            for (i = 0; i < ncode; i++)
                if ((code[2 * i] & 0xff) == UK_OP_CALL && i + 1 < ncode)
                    UK_EMIT(i + 1, UK_EDGE_RET_SITE);
        }
        break;
    default:
        if (pc + 1 < ncode) UK_EMIT(pc + 1, UK_EDGE_FALL);
        break;
    }
    /* 异常边: 每种可抛 tag 若有 handler 覆盖本 pc 则一条边 */
    {
        uint32_t mask = uk_ukl_op_trap_mask(op), tid;
        for (tid = 1; tid < 32; tid++) {
            uint32_t target;
            if (!(mask & (1u << tid))) continue;
            if (uk_ukl_tag_dispatch(handlers, tid, pc, &target)) {
                if (idx == k) {
                    *succ = target; *kind = UK_EDGE_EXC; *tag = tid;
                    return 1;
                }
                idx++;
            }
        }
    }
#undef UK_EMIT
    return 0;
}

/* ---- F1: 类型层抽象解释 ---- */
enum { UK_TY_INT = 0, UK_TY_CAP = 1, UK_TY_FLAGS = 2, UK_TY_TOP = 3 };

enum {
    UK_FIND_NONE = 0,
    UK_FIND_CAP_UNKNOWN,        /* syscall 时 r8 非单点: 需求集不可证 */
    UK_FIND_CAP_UNREGISTERED,   /* syscall 时 r8 单点未登记: 必 -ENOSYS */
    UK_FIND_FLAGS_UNSET,        /* 条件跳转时 r14 非 FLAGS */
    UK_FIND_FLAGS_CLOBBER,      /* 非 cmp 写 r14 */
    UK_FIND_CAP_AS_ADDR,        /* CAP/FLAGS 作访存基址 */
    UK_FIND_FLAGS_OPERAND,      /* FLAGS 作算术操作数 */
    UK_FIND_STACK_OVERFLOW,     /* call/push 时栈深可能 =256 */
    UK_FIND_STACK_UNDERFLOW,    /* pop 时栈深可能 =0 */
    UK_FIND_RET_EMPTY,          /* ret 时栈深可能 =0 (定义退出, 警告) */
    UK_FIND_UNREACHABLE,        /* 不可达 pc (警告) */
    UK_FIND_DIV_ZERO            /* 除数区间含 0 (定义结果 0, 信息) */
};
static const char *uk_ukl_finding_name(int kind) UK_UKL_TAG_UNUSED;
static const char *uk_ukl_finding_name(int kind) {
    switch (kind) {
    case UK_FIND_CAP_UNKNOWN: return "cap_unknown";
    case UK_FIND_CAP_UNREGISTERED: return "cap_unregistered";
    case UK_FIND_FLAGS_UNSET: return "flags_unset";
    case UK_FIND_FLAGS_CLOBBER: return "flags_clobber";
    case UK_FIND_CAP_AS_ADDR: return "cap_as_addr";
    case UK_FIND_FLAGS_OPERAND: return "flags_operand";
    case UK_FIND_STACK_OVERFLOW: return "stack_overflow_possible";
    case UK_FIND_STACK_UNDERFLOW: return "stack_underflow_possible";
    case UK_FIND_RET_EMPTY: return "ret_empty_possible";
    case UK_FIND_UNREACHABLE: return "unreachable";
    case UK_FIND_DIV_ZERO: return "div_zero_possible";
    default: return "none";
    }
}

typedef struct {
    uint32_t errors, warnings, infos;
    uint32_t reachable_pcs, unreachable_pcs;
    uint32_t exception_edges;   /* 可达故障 pc 的已覆盖异常边数 */
    uint32_t uncaught_traps;    /* 可达故障 (pc,tag) 无 handler 数 */
    uint32_t syscalls, syscalls_cap_known;
    uint32_t max_stack_hi;
    int first_finding_kind;
    uint32_t first_finding_pc;
    uint32_t finding_counts[12];
} uk_ukl_verify_report;

typedef struct {
    uint8_t ty[16];
    uint32_t lo[16], hi[16];
    /* 常量集 (第十一阶段): cset_n[r] 1..4 时 cset[r][0..n) 为该
     * 寄存器全部可能值的精确集 (无重复); 0 = 未知集 (memset 清零
     * 状态亦为未知, 不冒充空集)。区间 [lo,hi] 恒为集的包络或更宽。 */
    uint8_t cset_n[16];
    uint32_t cset[16][UK_UKL_CSET_MAX];
    /* 已知位域 (第十四阶段): kones/kzeros 为已知 1/0 位 (不交),
     * 未知位 = ~(kones|kzeros); memset 清零 = 全未知不冒充。
     * 可能值集 = {kones|sub : sub 子集未知位} 的过近似。 */
    uint32_t kones[16], kzeros[16];
    uint16_t slo, shi;         /* 栈深区间, shi 上限 257 哨兵 */
    /* 抽象栈槽位 (第十阶段): !sunknown 且 slo==shi<=64 时
     * sty/slo_v/shi_v[0..shi) 为逐槽类型/区间; 否则槽位无意义。
     * 第十一阶段逐槽另带常量集 scset, pop 恢复多值集。 */
    uint8_t sunknown;
    uint8_t sty[UK_UKL_ASTACK_MAX];
    uint32_t slo_v[UK_UKL_ASTACK_MAX], shi_v[UK_UKL_ASTACK_MAX];
    uint8_t scset_n[UK_UKL_ASTACK_MAX];
    uint32_t scset[UK_UKL_ASTACK_MAX][UK_UKL_CSET_MAX];
    uint32_t skones[UK_UKL_ASTACK_MAX], skzeros[UK_UKL_ASTACK_MAX];
    int8_t cmp_a, cmp_b;       /* 最近 cmp 操作数, -1 无 */
    uint8_t visited, updates;
} uk_ukl_astate;

/* 常量集并集: 任一侧未知或并集超 UK_UKL_CSET_MAX -> 未知集 (n=0)。
 * 返回写入的集大小。dst 不得与 a/b 重叠。 */
static uint8_t uk_ukl_cset_union(uint32_t *dst, const uint32_t *a,
                                 uint8_t an, const uint32_t *b,
                                 uint8_t bn) {
    uint8_t n = 0, i, j;
    if (!an || !bn) return 0;
    for (i = 0; i < an + bn; i++) {
        uint32_t v = i < an ? a[i] : b[i - an];
        int seen = 0;
        for (j = 0; j < n; j++) if (dst[j] == v) seen = 1;
        if (seen) continue;
        if (n >= UK_UKL_CSET_MAX) return 0;   /* 超限 widen 未知 */
        dst[n++] = v;
    }
    return n;
}
static int uk_ukl_cset_equal(const uint32_t *a, uint8_t an,
                             const uint32_t *b, uint8_t bn) {
    uint8_t i, j;
    if (an != bn) return 0;
    for (i = 0; i < an; i++) {
        int seen = 0;
        for (j = 0; j < bn; j++) if (b[j] == a[i]) seen = 1;
        if (!seen) return 0;
    }
    return 1;
}

/* 位填充: x 最高置位以下全置 1 (x=0 回 0)。OR/XOR 结果位只来自
 * 两操作数, 故结果 <= fill(ahi|bhi), 不必全宽。 */
static uint32_t uk_ukl_bitfill(uint32_t x) {
    x |= x >> 1; x |= x >> 2; x |= x >> 4; x |= x >> 8; x |= x >> 16;
    return x;
}
/* 区间 [lo,hi] 内每值都置 1 的位 (公共前缀位): lo/hi 首个不同位
 * 以下不保证, 以上相同位恒定。AND 结果含双侧公共强制位交集,
 * 故结果数值 >= 该交集 (位子集数值不增)。 */
static uint32_t uk_ukl_interval_forced_ones(uint32_t lo, uint32_t hi) {
    return lo & ~uk_ukl_bitfill(lo ^ hi);
}

/* ---- 已知位域 (第十四阶段) ----
 * 派生: 常量集取 AND/OR 补, 区间取公共前缀位; 两路均 sound,
 * 合并取并集并清冲突位 (冲突只可能源于不可行状态, 清位保 sound)。
 * syscall 枚举上限自由位 8 (256 值, 与区间宽 256 同量级有界)。 */
#define UK_UKL_KBITS_MAX_FREE 8
static void uk_ukl_kbits_from_interval(uint32_t lo, uint32_t hi,
                                       uint32_t *ones, uint32_t *zeros) {
    uint32_t common;
    if (lo > hi) { *ones = *zeros = 0; return; }
    common = ~uk_ukl_bitfill(lo ^ hi);
    *ones = lo & common;
    *zeros = ~lo & common;
}
static void uk_ukl_kbits_from_set(const uint32_t *set, uint8_t n,
                                  uint32_t *ones, uint32_t *zeros) {
    uint8_t i;
    uint32_t andv = 0xffffffffu, orv = 0;
    if (!n) { *ones = *zeros = 0; return; }
    for (i = 0; i < n; i++) { andv &= set[i]; orv |= set[i]; }
    *ones = andv; *zeros = ~orv;
}
static void uk_ukl_kbits_merge(uint32_t *ones, uint32_t *zeros,
                               uint32_t o2, uint32_t z2) {
    uint32_t o = *ones | o2, z = *zeros | z2;
    *ones = o & ~z;
    *zeros = z & ~o;
}
static int uk_ukl_kbits_free_count(uint32_t ones, uint32_t zeros) {
    uint32_t f = ~(ones | zeros);
    int n = 0;
    while (f) { f &= f - 1; n++; }
    return n;
}
/* 枚举可能值逐值查登记: 1 全登记 / -1 全未登记 / 0 混合、自由位
 * 过多或 ones/zeros 冲突 (不冒充)。枚举集是实际值集过近似, 故
 * 全登记/全未登记结论 sound, 混合只判未知不判确定未登记。 */
static int uk_ukl_kbits_cap_class(uint32_t ones, uint32_t zeros)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_kbits_cap_class(uint32_t ones, uint32_t zeros) {
    uint32_t freeb, sub;
    int any_reg = 0, any_unreg = 0;
    if (ones & zeros) return 0;
    if (uk_ukl_kbits_free_count(ones, zeros) > UK_UKL_KBITS_MAX_FREE)
        return 0;
    freeb = ~(ones | zeros);
    for (sub = freeb;; sub = (sub - 1) & freeb) {
        if (uk_ukl_cap_find(ones | sub)) any_reg = 1; else any_unreg = 1;
        if (any_reg && any_unreg) return 0;
        if (!sub) break;
    }
    return any_reg ? 1 : -1;
}
/* 枚举可能值成本上界 (未登记按 deny 档); 自由位过多回封顶。 */
static uint32_t uk_ukl_kbits_cap_max_cost(uint32_t ones, uint32_t zeros)
    UK_UKL_TAG_UNUSED;
static uint32_t uk_ukl_kbits_cap_max_cost(uint32_t ones, uint32_t zeros) {
    uint32_t freeb, sub, m = 0;
    if ((ones & zeros) ||
        uk_ukl_kbits_free_count(ones, zeros) > UK_UKL_KBITS_MAX_FREE)
        return UK_UKL_COST_CAP_CEIL;
    freeb = ~(ones | zeros);
    for (sub = freeb;; sub = (sub - 1) & freeb) {
        uint32_t c = uk_ukl_cap_cost(ones | sub);
        if (c > m) m = c;
        if (!sub) break;
    }
    return m;
}

/* 条件边关系码 (与 uk_ukl_refine_cond 内 REL_* 同序) */
#define UK_UKL_REL_LT 0
#define UK_UKL_REL_LE 1
#define UK_UKL_REL_GT 2
#define UK_UKL_REL_GE 3
#define UK_UKL_REL_EQ 4
#define UK_UKL_REL_NE 5
/* 已知位条件边枚举精化 (第十五阶段 D): 枚举已知位可能值
 * (自由位 <=8) 与区间 [lo,hi] 交集, 逐值按有符号关系 rel
 * 对 v 过滤。返回 1=已精化 (out_* 为保留集包络/已知位,
 * kept/kept_n 在保留值 <=UK_UKL_CSET_MAX 时物化常量集否则
 * kept_n=0), 0=无可能值满足关系 (边不可行), -1=不可精化
 * (ones/zeros 冲突/自由位过多/区间空, 调用方回退旧精化)。
 * 枚举集是实际值集过近似 (已知位/区间双不变式), 过滤后
 * 仍含全部实际边值, sound。 */
static int uk_ukl_kbits_refine_rel(uint32_t ones, uint32_t zeros,
                                   uint32_t lo, uint32_t hi,
                                   int rel, uint32_t v,
                                   uint32_t *out_lo, uint32_t *out_hi,
                                   uint32_t *out_ones,
                                   uint32_t *out_zeros,
                                   uint32_t *kept, uint8_t *kept_n)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_kbits_refine_rel(uint32_t ones, uint32_t zeros,
                                   uint32_t lo, uint32_t hi,
                                   int rel, uint32_t v,
                                   uint32_t *out_lo, uint32_t *out_hi,
                                   uint32_t *out_ones,
                                   uint32_t *out_zeros,
                                   uint32_t *kept, uint8_t *kept_n) {
    uint32_t freeb, sub, andv = 0xffffffffu, orv = 0;
    uint32_t mn = 0xffffffffu, mx = 0, total = 0;
    if (kept_n) *kept_n = 0;
    if ((ones & zeros) || lo > hi ||
        uk_ukl_kbits_free_count(ones, zeros) > UK_UKL_KBITS_MAX_FREE)
        return -1;
    freeb = ~(ones | zeros);
    for (sub = freeb;; sub = (sub - 1) & freeb) {
        uint32_t x = ones | sub;
        int32_t sx = (int32_t)x, sv = (int32_t)v;
        int ok = rel == UK_UKL_REL_EQ ? sx == sv :
                 rel == UK_UKL_REL_NE ? sx != sv :
                 rel == UK_UKL_REL_LT ? sx < sv :
                 rel == UK_UKL_REL_LE ? sx <= sv :
                 rel == UK_UKL_REL_GT ? sx > sv : sx >= sv;
        if (ok && x >= lo && x <= hi) {
            if (x < mn) mn = x;
            if (x > mx) mx = x;
            andv &= x; orv |= x;
            if (kept && total < UK_UKL_CSET_MAX) kept[total] = x;
            total++;
        }
        if (!sub) break;
    }
    if (!total) return 0;
    *out_lo = mn; *out_hi = mx;
    *out_ones = andv; *out_zeros = ~orv;
    if (kept_n && total <= UK_UKL_CSET_MAX)
        *kept_n = (uint8_t)total;
    return 1;
}
/* 常量集 x 已知位双侧条件边精化 (第十六阶段 D): rel 为
 * cmp_a 与 cmp_b 的有符号关系; set_is_a 指常量集侧为 cmp_a。
 * 枚举已知位侧可能值 (自由位 <=8) ∩ 区间, 与常量集逐对
 * 存在性过滤双侧。返回 1=已精化 (kept_set/kept_set_n 为
 * 过滤后常量集, out_* 为已知位侧保留集包络/已知位,
 * kept_k/kept_k_n 在保留值 <=UK_UKL_CSET_MAX 时物化),
 * 0=无满足对 (边不可行), -1=不可精化 (集空/冲突/自由位
 * 过多/区间空, 调用方回退旧路径)。枚举集是实际值集过
 * 近似、常量集精确, 存在性过滤后双侧仍含全部实际边值,
 * sound。 */
static int uk_ukl_refine_cset_kbits(const uint32_t *set, uint8_t set_n,
                                    int set_is_a, int rel,
                                    uint32_t ones, uint32_t zeros,
                                    uint32_t lo, uint32_t hi,
                                    uint32_t *kept_set,
                                    uint8_t *kept_set_n,
                                    uint32_t *out_lo, uint32_t *out_hi,
                                    uint32_t *out_ones,
                                    uint32_t *out_zeros,
                                    uint32_t *kept_k, uint8_t *kept_k_n)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_refine_cset_kbits(const uint32_t *set, uint8_t set_n,
                                    int set_is_a, int rel,
                                    uint32_t ones, uint32_t zeros,
                                    uint32_t lo, uint32_t hi,
                                    uint32_t *kept_set,
                                    uint8_t *kept_set_n,
                                    uint32_t *out_lo, uint32_t *out_hi,
                                    uint32_t *out_ones,
                                    uint32_t *out_zeros,
                                    uint32_t *kept_k, uint8_t *kept_k_n) {
    uint32_t freeb, sub, andv = 0xffffffffu, orv = 0;
    uint32_t mn = 0xffffffffu, mx = 0, total_k = 0;
    uint8_t i, kn_set = 0;
    int set_ok[UK_UKL_CSET_MAX];
    if (kept_k_n) *kept_k_n = 0;
    if (kept_set_n) *kept_set_n = 0;
    if (!set_n || set_n > UK_UKL_CSET_MAX || (ones & zeros) ||
        lo > hi ||
        uk_ukl_kbits_free_count(ones, zeros) > UK_UKL_KBITS_MAX_FREE)
        return -1;
    for (i = 0; i < set_n; i++) set_ok[i] = 0;
    freeb = ~(ones | zeros);
    for (sub = freeb;; sub = (sub - 1) & freeb) {
        uint32_t x = ones | sub;
        int k_ok = 0;
        if (x >= lo && x <= hi) {
            for (i = 0; i < set_n; i++) {
                int32_t sa = (int32_t)(set_is_a ? set[i] : x);
                int32_t sb = (int32_t)(set_is_a ? x : set[i]);
                int ok = rel == UK_UKL_REL_EQ ? sa == sb :
                         rel == UK_UKL_REL_NE ? sa != sb :
                         rel == UK_UKL_REL_LT ? sa < sb :
                         rel == UK_UKL_REL_LE ? sa <= sb :
                         rel == UK_UKL_REL_GT ? sa > sb : sa >= sb;
                if (ok) { set_ok[i] = 1; k_ok = 1; }
            }
        }
        if (k_ok) {
            if (x < mn) mn = x;
            if (x > mx) mx = x;
            andv &= x; orv |= x;
            if (kept_k && total_k < UK_UKL_CSET_MAX)
                kept_k[total_k] = x;
            total_k++;
        }
        if (!sub) break;
    }
    for (i = 0; i < set_n; i++)
        if (set_ok[i]) kept_set[kn_set++] = set[i];
    if (!total_k || !kn_set) return 0;
    *kept_set_n = kn_set;
    *out_lo = mn; *out_hi = mx;
    *out_ones = andv; *out_zeros = ~orv;
    if (kept_k_n && total_k <= UK_UKL_CSET_MAX)
        *kept_k_n = (uint8_t)total_k;
    return 1;
}
/* 已知位 x 已知位双侧条件边精化 (第十七阶段 B): rel 为
 * cmp_a 与 cmp_b 的有符号关系。双侧均无常量集时枚举双侧
 * 可能值 (各自自由位 <=8 且总和 <=12, 逐边至多 4096 对)
 * ∩ 各自区间, 逐对存在性过滤双侧。返回 1=已精化
 * (out_a/out_b 为双侧保留集包络/已知位, kept_a/b 在
 * 保留值 <=UK_UKL_CSET_MAX 时物化常量集否则 kept_n=0),
 * 0=无满足对 (边不可行), -1=不可精化 (冲突/自由位过多/
 * 总和超限/区间空, 调用方回退旧路径)。枚举集双侧均为
 * 实际值集过近似, 存在性过滤后双侧仍含全部实际边值,
 * sound。 */
#define UK_UKL_KBITS_DUAL_MAX_FREE_SUM 12
static int uk_ukl_refine_kbits_kbits(
    uint32_t a_ones, uint32_t a_zeros, uint32_t a_lo, uint32_t a_hi,
    uint32_t b_ones, uint32_t b_zeros, uint32_t b_lo, uint32_t b_hi,
    int rel,
    uint32_t *out_a_lo, uint32_t *out_a_hi,
    uint32_t *out_a_ones, uint32_t *out_a_zeros,
    uint32_t *kept_a, uint8_t *kept_a_n,
    uint32_t *out_b_lo, uint32_t *out_b_hi,
    uint32_t *out_b_ones, uint32_t *out_b_zeros,
    uint32_t *kept_b, uint8_t *kept_b_n)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_refine_kbits_kbits(
    uint32_t a_ones, uint32_t a_zeros, uint32_t a_lo, uint32_t a_hi,
    uint32_t b_ones, uint32_t b_zeros, uint32_t b_lo, uint32_t b_hi,
    int rel,
    uint32_t *out_a_lo, uint32_t *out_a_hi,
    uint32_t *out_a_ones, uint32_t *out_a_zeros,
    uint32_t *kept_a, uint8_t *kept_a_n,
    uint32_t *out_b_lo, uint32_t *out_b_hi,
    uint32_t *out_b_ones, uint32_t *out_b_zeros,
    uint32_t *kept_b, uint8_t *kept_b_n) {
    uint32_t va[1u << UK_UKL_KBITS_MAX_FREE];
    uint32_t vb[1u << UK_UKL_KBITS_MAX_FREE];
    uint8_t oka[1u << UK_UKL_KBITS_MAX_FREE];
    uint8_t okb[1u << UK_UKL_KBITS_MAX_FREE];
    uint32_t na = 0, nb = 0, sub, i, j;
    uint32_t a_and = 0xffffffffu, a_or = 0, a_mn = 0xffffffffu, a_mx = 0;
    uint32_t b_and = 0xffffffffu, b_or = 0, b_mn = 0xffffffffu, b_mx = 0;
    uint32_t total_a = 0, total_b = 0;
    int fa, fb;
    if (kept_a_n) *kept_a_n = 0;
    if (kept_b_n) *kept_b_n = 0;
    if ((a_ones & a_zeros) || (b_ones & b_zeros) ||
        a_lo > a_hi || b_lo > b_hi)
        return -1;
    fa = uk_ukl_kbits_free_count(a_ones, a_zeros);
    fb = uk_ukl_kbits_free_count(b_ones, b_zeros);
    if (fa > UK_UKL_KBITS_MAX_FREE || fb > UK_UKL_KBITS_MAX_FREE ||
        fa + fb > UK_UKL_KBITS_DUAL_MAX_FREE_SUM)
        return -1;
    sub = ~(a_ones | a_zeros);
    for (;;) {
        uint32_t x = a_ones | sub;
        if (x >= a_lo && x <= a_hi) { va[na] = x; oka[na] = 0; na++; }
        if (!sub) break;
        sub = (sub - 1) & ~(a_ones | a_zeros);
    }
    sub = ~(b_ones | b_zeros);
    for (;;) {
        uint32_t x = b_ones | sub;
        if (x >= b_lo && x <= b_hi) { vb[nb] = x; okb[nb] = 0; nb++; }
        if (!sub) break;
        sub = (sub - 1) & ~(b_ones | b_zeros);
    }
    if (!na || !nb) return 0;
    for (i = 0; i < na; i++) {
        int32_t sa = (int32_t)va[i];
        for (j = 0; j < nb; j++) {
            int32_t sb = (int32_t)vb[j];
            int ok = rel == UK_UKL_REL_EQ ? sa == sb :
                     rel == UK_UKL_REL_NE ? sa != sb :
                     rel == UK_UKL_REL_LT ? sa < sb :
                     rel == UK_UKL_REL_LE ? sa <= sb :
                     rel == UK_UKL_REL_GT ? sa > sb : sa >= sb;
            if (ok) { oka[i] = 1; okb[j] = 1; }
        }
    }
    for (i = 0; i < na; i++) if (oka[i]) {
        uint32_t x = va[i];
        if (x < a_mn) a_mn = x;
        if (x > a_mx) a_mx = x;
        a_and &= x; a_or |= x;
        if (kept_a && total_a < UK_UKL_CSET_MAX) kept_a[total_a] = x;
        total_a++;
    }
    for (j = 0; j < nb; j++) if (okb[j]) {
        uint32_t x = vb[j];
        if (x < b_mn) b_mn = x;
        if (x > b_mx) b_mx = x;
        b_and &= x; b_or |= x;
        if (kept_b && total_b < UK_UKL_CSET_MAX) kept_b[total_b] = x;
        total_b++;
    }
    if (!total_a || !total_b) return 0;
    *out_a_lo = a_mn; *out_a_hi = a_mx;
    *out_a_ones = a_and; *out_a_zeros = ~a_or;
    *out_b_lo = b_mn; *out_b_hi = b_mx;
    *out_b_ones = b_and; *out_b_zeros = ~b_or;
    if (kept_a_n && total_a <= UK_UKL_CSET_MAX)
        *kept_a_n = (uint8_t)total_a;
    if (kept_b_n && total_b <= UK_UKL_CSET_MAX)
        *kept_b_n = (uint8_t)total_b;
    return 1;
}
/* 区间 x 区间双侧条件边精化 (第十八阶段): rel 为 cmp_a 与
 * cmp_b 的有符号关系。双侧均无常量集且已知位双侧精化不可用
 * 时解析收紧: 序关系 (LT/LE/GT/GE) 仅双侧同符号半区时
 * 有符号序与无符号序一致才收紧, 跨半区回 -1 回退旧路径;
 * EQ 取区间交集、NE 削与对方单点相等的端点, 不限半区。
 * 返回 1=已精化 (out_* 为收紧后双侧区间, 可能与入参相同),
 * 0=无满足对 (边不可行), -1=不可精化 (区间空/跨半区序
 * 关系)。区间是实际值集过近似, 收紧规则逐条为边关系
 * 的必要条件 (如 LT 时 a<=b_hi-1 且 b>=a_lo+1), 故收紧后
 * 仍含全部实际边值, sound; NE 非单点情形不收紧只判
 * 双单点相等不可行, 不冒充精确包络。 */
static int uk_ukl_refine_interval_interval(
    uint32_t a_lo, uint32_t a_hi, uint32_t b_lo, uint32_t b_hi,
    int rel,
    uint32_t *out_a_lo, uint32_t *out_a_hi,
    uint32_t *out_b_lo, uint32_t *out_b_hi)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_refine_interval_interval(
    uint32_t a_lo, uint32_t a_hi, uint32_t b_lo, uint32_t b_hi,
    int rel,
    uint32_t *out_a_lo, uint32_t *out_a_hi,
    uint32_t *out_b_lo, uint32_t *out_b_hi) {
    uint32_t alo = a_lo, ahi = a_hi, blo = b_lo, bhi = b_hi;
    if (a_lo > a_hi || b_lo > b_hi) return -1;
    if (rel == UK_UKL_REL_EQ) {
        alo = a_lo > b_lo ? a_lo : b_lo;
        ahi = a_hi < b_hi ? a_hi : b_hi;
        if (alo > ahi) return 0;
        blo = alo; bhi = ahi;
    } else if (rel == UK_UKL_REL_NE) {
        if (a_lo == a_hi && b_lo == b_hi && a_lo == b_lo)
            return 0;
        if (b_lo == b_hi) {
            if (alo == b_lo) alo++;
            if (ahi == b_lo) ahi--;
            if (alo > ahi) return 0;
        }
        if (a_lo == a_hi) {
            if (blo == a_lo) blo++;
            if (bhi == a_lo) bhi--;
            if (blo > bhi) return 0;
        }
    } else {
        /* 序关系: 双侧须同符号半区 */
        if ((a_hi >= 0x80000000u) != (b_hi >= 0x80000000u) ||
            (a_lo >= 0x80000000u) != (a_hi >= 0x80000000u) ||
            (b_lo >= 0x80000000u) != (b_hi >= 0x80000000u))
            return -1;
        switch (rel) {
        case UK_UKL_REL_LT:
            if (a_lo >= b_hi) return 0;
            if (ahi > b_hi - 1) ahi = b_hi - 1;
            if (blo < a_lo + 1) blo = a_lo + 1;
            break;
        case UK_UKL_REL_LE:
            if (a_lo > b_hi) return 0;
            if (ahi > b_hi) ahi = b_hi;
            if (blo < a_lo) blo = a_lo;
            break;
        case UK_UKL_REL_GT:
            if (a_hi <= b_lo) return 0;
            if (alo < b_lo + 1) alo = b_lo + 1;
            if (bhi > a_hi - 1) bhi = a_hi - 1;
            break;
        case UK_UKL_REL_GE:
            if (a_hi < b_lo) return 0;
            if (alo < b_lo) alo = b_lo;
            if (bhi > a_hi) bhi = a_hi;
            break;
        default:
            return -1;
        }
        if (alo > ahi || blo > bhi) return 0;
    }
    *out_a_lo = alo; *out_a_hi = ahi;
    *out_b_lo = blo; *out_b_hi = bhi;
    return 1;
}
/* 二元运算已知位传播。blo/bhi 为右操作数区间 (移位量/除数判定)。
 * AND/OR/XOR 精确; ADD/SUB 逐位枚举进位/借位可能性 (位间相关性
 * 丢失只扩大可能集, sound); 移位量区间宽 <=8 时逐移位量取交;
 * MUL/DIV/MOD 仅单点幂二或零时精确, 其余全未知靠区间/集派生
 * 合并补。 */
static void uk_ukl_kbits_binop(uint32_t op, uint32_t ao, uint32_t az,
                               uint32_t bo, uint32_t bz,
                               uint32_t blo, uint32_t bhi,
                               uint32_t *ones, uint32_t *zeros) {
    *ones = *zeros = 0;
    switch (op) {
    case UK_OP_AND: case UK_OP_ANDI:
        *ones = ao & bo; *zeros = az | bz; return;
    case UK_OP_OR: case UK_OP_ORI:
        *ones = ao | bo; *zeros = az & bz; return;
    case UK_OP_XOR: case UK_OP_XORI:
        *ones = (ao & bz) | (az & bo);
        *zeros = (ao & bo) | (az & bz); return;
    case UK_OP_ADD: case UK_OP_ADDI:
    case UK_OP_SUB: case UK_OP_SUBI: {
        int is_sub = (op == UK_OP_SUB || op == UK_OP_SUBI);
        int carry_poss = 1, i;   /* bit0/1: 进位(借位)可能为 0/1 */
        for (i = 0; i < 32; i++) {
            uint32_t bit = 1u << i;
            int ap = (ao & bit) ? 2 : (az & bit) ? 1 : 3;
            int bp = (bo & bit) ? 2 : (bz & bit) ? 1 : 3;
            int sum_poss = 0, next_poss = 0, av, bv, cv;
            for (av = 0; av < 2; av++) if (ap & (1 << av))
                for (bv = 0; bv < 2; bv++) if (bp & (1 << bv))
                    for (cv = 0; cv < 2; cv++) if (carry_poss & (1 << cv)) {
                        int r = is_sub ? (av ^ bv ^ cv)
                                       : ((av + bv + cv) & 1);
                        int nc = is_sub ? (av < bv + cv)
                                        : (av + bv + cv >= 2);
                        sum_poss |= 1 << r;
                        next_poss |= 1 << nc;
                    }
            if (sum_poss == 1) *zeros |= bit;
            else if (sum_poss == 2) *ones |= bit;
            carry_poss = next_poss;
        }
        return;
    }
    case UK_OP_SHL: case UK_OP_SHR: {
        uint32_t o = 0xffffffffu, z = 0xffffffffu, s;
        if (bhi >= 32 || bhi - blo > 8) return;
        for (s = blo; s <= bhi; s++) {
            uint32_t so, sz;
            if (op == UK_OP_SHL) {
                so = ao << s;
                sz = (az << s) | (s ? ((1u << s) - 1) : 0);
            } else {
                so = ao >> s;
                sz = (az >> s) | (s ? (~0u << (32 - s)) : 0);
            }
            o &= so; z &= sz;
        }
        *ones = o; *zeros = z & ~o; return;
    }
    case UK_OP_MUL: case UK_OP_MULI: {
        /* 任一侧单点 0/幂二: 化移位/零; 其余全未知 */
        uint32_t v;
        int a_point = (ao | az) == 0xffffffffu;
        int b_point = (bo | bz) == 0xffffffffu;
        if (b_point) v = bo;
        else if (a_point) { /* 交换: 以 a 为乘数, b 为被乘数 */
            uint32_t t;
            t = ao; ao = bo; bo = t; t = az; az = bz; bz = t;
            v = bo;
        } else return;
        if (!v) { *ones = 0; *zeros = 0xffffffffu; return; }
        if (!(v & (v - 1))) {
            uint32_t s = 0;
            while ((1u << s) != v) s++;
            uk_ukl_kbits_binop(UK_OP_SHL, ao, az, s, ~s, s, s,
                               ones, zeros);
        }
        return;
    }
    case UK_OP_DIV: case UK_OP_DIVI:
        if (blo == bhi && blo && !(blo & (blo - 1))) {
            uint32_t s = 0;
            while ((1u << s) != blo) s++;
            uk_ukl_kbits_binop(UK_OP_SHR, ao, az, s, ~s, s, s,
                               ones, zeros);
        }
        return;
    case UK_OP_MOD: case UK_OP_MODI:
        if (blo == bhi && blo && !(blo & (blo - 1))) {
            *ones = ao & (blo - 1);
            *zeros = az | ~(blo - 1);
        }
        return;
    default:
        return;
    }
}

/* 抽象栈是否精确已知 (深度单点且未 widen) */
static int uk_ukl_astack_exact(const uk_ukl_astate *s) {
    return !s->sunknown && s->slo == s->shi && s->shi <= UK_UKL_ASTACK_MAX;
}

static void uk_ukl_state_init(uk_ukl_astate *s, int zero_init) {
    int i;
    memset(s, 0, sizeof(*s));
    for (i = 0; i < 16; i++) {
        s->ty[i] = zero_init ? UK_TY_INT : UK_TY_TOP;
        s->lo[i] = 0;
        s->hi[i] = zero_init ? 0 : 0xffffffffu;
        s->cset_n[i] = zero_init ? 1 : 0;   /* 入口零值集 {0} */
        s->cset[i][0] = 0;
        s->kones[i] = 0;
        s->kzeros[i] = zero_init ? 0xffffffffu : 0;
    }
    s->slo = s->shi = 0;
    s->cmp_a = s->cmp_b = -1;
    s->visited = 1;
}

static void uk_ukl_state_set_cset(uk_ukl_astate *s, uint32_t r, uint8_t ty,
                                  uint32_t lo, uint32_t hi,
                                  const uint32_t *set, uint8_t set_n) {
    uint8_t i;
    s->ty[r] = ty; s->lo[r] = lo; s->hi[r] = hi;
    s->cset_n[r] = set_n;
    for (i = 0; i < set_n; i++) s->cset[r][i] = set[i];
    /* 已知位派生 (第十四阶段): 有集按集, 无集按区间公共前缀;
     * 调用方有更强传播结果时在 set 后 merge 覆盖补强。 */
    if (set_n)
        uk_ukl_kbits_from_set(set, set_n, &s->kones[r], &s->kzeros[r]);
    else
        uk_ukl_kbits_from_interval(lo, hi, &s->kones[r], &s->kzeros[r]);
    if (s->cmp_a == (int8_t)r || s->cmp_b == (int8_t)r || r == 14) {
        s->cmp_a = s->cmp_b = -1;
    }
    /* 写 r8 且常量集全为已登记能力: 提升 CAP (单点为其特例,
     * mov/addi/join 多值链亦然; 集含未登记值不提升) */
    if (r == 8 && set_n &&
        uk_ukl_cap_set_all_registered(s->cset[r], set_n))
        s->ty[r] = UK_TY_CAP;
}
static void uk_ukl_state_set(uk_ukl_astate *s, uint32_t r, uint8_t ty,
                             uint32_t lo, uint32_t hi) {
    /* 区间单点即单值集; 非单点未知集 (调用方有精确集时用 _cset) */
    uk_ukl_state_set_cset(s, r, ty, lo, hi, &lo, lo == hi ? 1 : 0);
}

static uint8_t uk_ukl_ty_join(uint8_t a, uint8_t b) {
    if (a == b) return a;
    return UK_TY_TOP;
}

/* join src 入 dst, 返回 dst 是否变化。widen: dst 更新次数超阈值时
 * 扩张侧 widen 到程序常量阈值 (lo 向下取阈值, hi 向上取阈值, 无
 * 阈值到极值), 保证不动点终止且不丢 1 这类精化下界。最终无变化
 * 状态是归纳不变量, widening 路径不影响 soundness。 */
static int uk_ukl_state_join(uk_ukl_astate *dst, const uk_ukl_astate *src,
                             const uint32_t *thr, uint32_t nthr) {
    int changed = 0, i, widen;
    if (!dst->visited) {
        uint8_t upd = dst->updates;
        *dst = *src;
        dst->updates = upd;
        dst->visited = 1;
        return 1;
    }
    widen = dst->updates > 24;
    for (i = 0; i < 16; i++) {
        uint8_t ty = uk_ukl_ty_join(dst->ty[i], src->ty[i]);
        uint32_t lo = dst->lo[i] < src->lo[i] ? dst->lo[i] : src->lo[i];
        uint32_t hi = dst->hi[i] > src->hi[i] ? dst->hi[i] : src->hi[i];
        if (widen) {
            uint32_t t;
            if (lo < dst->lo[i]) {
                uint32_t w = 0;
                for (t = 0; t < nthr; t++)
                    if (thr[t] <= lo && thr[t] > w) w = thr[t];
                lo = w;
            }
            if (hi > dst->hi[i]) {
                uint32_t w = 0xffffffffu;
                for (t = 0; t < nthr; t++)
                    if (thr[t] >= hi && thr[t] < w) w = thr[t];
                hi = w;
            }
        }
        if (ty != dst->ty[i] || lo != dst->lo[i] || hi != dst->hi[i]) {
            dst->ty[i] = ty; dst->lo[i] = lo; dst->hi[i] = hi;
            changed = 1;
        }
        /* 常量集 join 取并集 (第十一阶段): 与区间 widen 独立,
         * 并集精确性不因区间扩张而丢; 超 4 值 widen 未知集。
         * 集只单调增长或落未知, 不动点终止性不变。 */
        {
            uint32_t uset[UK_UKL_CSET_MAX];
            uint8_t un = uk_ukl_cset_union(uset, dst->cset[i],
                                           dst->cset_n[i], src->cset[i],
                                           src->cset_n[i]);
            if (!uk_ukl_cset_equal(dst->cset[i], dst->cset_n[i],
                                   uset, un)) {
                uint8_t j;
                dst->cset_n[i] = un;
                for (j = 0; j < un; j++) dst->cset[i][j] = uset[j];
                changed = 1;
            }
        }
        /* 已知位 join 取交 (第十四阶段): 只保留双侧都已知的位,
         * 单调减少, 不动点终止性不变 */
        {
            uint32_t ko = dst->kones[i] & src->kones[i];
            uint32_t kz = dst->kzeros[i] & src->kzeros[i];
            if (ko != dst->kones[i] || kz != dst->kzeros[i]) {
                dst->kones[i] = ko; dst->kzeros[i] = kz;
                changed = 1;
            }
        }
    }
    {
        uint16_t slo = dst->slo < src->slo ? dst->slo : src->slo;
        uint16_t shi = dst->shi > src->shi ? dst->shi : src->shi;
        /* 抽象栈 join (第十阶段): 两侧精确同深度才逐槽 join,
         * 否则 widen 未知栈 (pop 回 TOP, 不冒充已知) */
        int dst_exact = uk_ukl_astack_exact(dst);
        int src_exact = uk_ukl_astack_exact(src);
        if (dst_exact && src_exact && dst->shi == src->shi) {
            uint32_t d;
            for (d = 0; d < dst->shi; d++) {
                uint8_t ty = uk_ukl_ty_join(dst->sty[d], src->sty[d]);
                uint32_t lo = dst->slo_v[d] < src->slo_v[d]
                                  ? dst->slo_v[d] : src->slo_v[d];
                uint32_t hi = dst->shi_v[d] > src->shi_v[d]
                                  ? dst->shi_v[d] : src->shi_v[d];
                if (widen) {
                    uint32_t t;
                    if (lo < dst->slo_v[d]) {
                        uint32_t w = 0;
                        for (t = 0; t < nthr; t++)
                            if (thr[t] <= lo && thr[t] > w) w = thr[t];
                        lo = w;
                    }
                    if (hi > dst->shi_v[d]) {
                        uint32_t w = 0xffffffffu;
                        for (t = 0; t < nthr; t++)
                            if (thr[t] >= hi && thr[t] < w) w = thr[t];
                        hi = w;
                    }
                }
                if (ty != dst->sty[d] || lo != dst->slo_v[d] ||
                    hi != dst->shi_v[d]) {
                    dst->sty[d] = ty; dst->slo_v[d] = lo;
                    dst->shi_v[d] = hi; changed = 1;
                }
                {
                    uint32_t uset[UK_UKL_CSET_MAX];
                    uint8_t un = uk_ukl_cset_union(
                        uset, dst->scset[d], dst->scset_n[d],
                        src->scset[d], src->scset_n[d]);
                    if (!uk_ukl_cset_equal(dst->scset[d],
                                           dst->scset_n[d], uset, un)) {
                        uint8_t j;
                        dst->scset_n[d] = un;
                        for (j = 0; j < un; j++)
                            dst->scset[d][j] = uset[j];
                        changed = 1;
                    }
                }
                {
                    uint32_t ko = dst->skones[d] & src->skones[d];
                    uint32_t kz = dst->skzeros[d] & src->skzeros[d];
                    if (ko != dst->skones[d] || kz != dst->skzeros[d]) {
                        dst->skones[d] = ko; dst->skzeros[d] = kz;
                        changed = 1;
                    }
                }
            }
        } else if (!dst->sunknown) {
            dst->sunknown = 1; changed = 1;
        }
        if (widen && shi > dst->shi) shi = UK_UKL_STACK_MAX + 1;
        if (slo != dst->slo || shi != dst->shi) {
            dst->slo = slo; dst->shi = shi; changed = 1;
        }
    }
    if (dst->cmp_a != src->cmp_a || dst->cmp_b != src->cmp_b) {
        if (dst->cmp_a != -1 || dst->cmp_b != -1) changed = 1;
        dst->cmp_a = dst->cmp_b = -1;
    }
    return changed;
}

/* 二元运算区间 (无符号回绕语义: 跨回绕边界即全区间, 全回绕侧
 * 精确平移, 单点精确)。第十三阶段精化见文件头。 */
static void uk_ukl_interval_binop(uint32_t op, uint32_t alo, uint32_t ahi,
                                  uint32_t blo, uint32_t bhi,
                                  uint32_t *lo, uint32_t *hi) {
    uint64_t l, h;
    if (alo == ahi && blo == bhi) {
        uint32_t x = alo, y = blo, v = 0;
        switch (op) {
        case UK_OP_ADD: case UK_OP_ADDI: v = x + y; break;
        case UK_OP_SUB: case UK_OP_SUBI: v = x - y; break;
        case UK_OP_MUL: case UK_OP_MULI: v = x * y; break;
        case UK_OP_AND: case UK_OP_ANDI: v = x & y; break;
        case UK_OP_OR: case UK_OP_ORI: v = x | y; break;
        case UK_OP_XOR: case UK_OP_XORI: v = x ^ y; break;
        case UK_OP_SHL: v = x << (y & 31); break;
        case UK_OP_SHR: v = x >> (y & 31); break;
        case UK_OP_DIV: case UK_OP_DIVI: v = y ? x / y : 0; break;
        case UK_OP_MOD: case UK_OP_MODI: v = y ? x % y : 0; break;
        default: v = 0; break;
        }
        *lo = *hi = v;
        return;
    }
    switch (op) {
    case UK_OP_ADD: case UK_OP_ADDI:
        l = (uint64_t)alo + blo; h = (uint64_t)ahi + bhi;
        if (h <= 0xffffffffull) { *lo = (uint32_t)l; *hi = (uint32_t)h; }
        else if (l > 0xffffffffull && h < 0x200000000ull) {
            /* 全回绕侧: 结果区间整体平移 -2^32, 仍精确包络 */
            *lo = (uint32_t)(l - 0x100000000ull);
            *hi = (uint32_t)(h - 0x100000000ull);
        } else { *lo = 0; *hi = 0xffffffffu; }   /* 跨边界 */
        break;
    case UK_OP_SUB: case UK_OP_SUBI:
        if (alo >= bhi) { *lo = alo - bhi; *hi = ahi - blo; }
        else if (ahi < blo) {
            /* 全回绕侧: 结果 ∈ [2^32-(bhi-alo), 2^32-(blo-ahi)] */
            *lo = 0u - (bhi - alo); *hi = 0u - (blo - ahi);
        } else { *lo = 0; *hi = 0xffffffffu; }   /* 跨边界 */
        break;
    case UK_OP_MUL: case UK_OP_MULI:
        h = (uint64_t)ahi * bhi;
        if (h > 0xffffffffull) { *lo = 0; *hi = 0xffffffffu; }
        else { *lo = (uint32_t)((uint64_t)alo * blo); *hi = (uint32_t)h; }
        break;
    case UK_OP_AND: case UK_OP_ANDI:
        *lo = uk_ukl_interval_forced_ones(alo, ahi) &
              uk_ukl_interval_forced_ones(blo, bhi);
        *hi = ahi < bhi ? ahi : bhi;
        break;
    case UK_OP_OR: case UK_OP_ORI:
        /* 常量侧与另一侧可能位 (bitfill(hi), 非 hi 本身) 不交时
         * OR=加法, 区间精确平移
         * (掩码选择器 andi 7 / ori 1024 -> [1024,1031] 可证);
         * 否则下界取双侧下界大者 (x|y>=x 且 >=y), 上界位填充。 */
        if (blo == bhi && !(uk_ukl_bitfill(ahi) & blo)) { *lo = alo + blo; *hi = ahi + blo; }
        else if (alo == ahi && !(uk_ukl_bitfill(bhi) & alo)) {
            *lo = blo + alo; *hi = bhi + alo;
        } else {
            *lo = alo > blo ? alo : blo;
            *hi = uk_ukl_bitfill(ahi | bhi);
        }
        break;
    case UK_OP_XOR: case UK_OP_XORI:
        /* 不交位时 XOR=OR=加法同上; 否则只保位填充上界。 */
        if (blo == bhi && !(uk_ukl_bitfill(ahi) & blo)) { *lo = alo + blo; *hi = ahi + blo; }
        else if (alo == ahi && !(uk_ukl_bitfill(bhi) & alo)) {
            *lo = blo + alo; *hi = bhi + alo;
        } else { *lo = 0; *hi = uk_ukl_bitfill(ahi | bhi); }
        break;
    case UK_OP_SHL:
        /* VM 移位量 &31; 移位区间全 <32 且不溢出才精确包络,
         * 跨 32/可能溢出回全宽不冒充。 */
        if (bhi < 32 && ahi <= (0xffffffffu >> bhi)) {
            *lo = alo << blo; *hi = ahi << bhi;
        } else { *lo = 0; *hi = 0xffffffffu; }
        break;
    case UK_OP_SHR:
        if (bhi < 32) { *lo = alo >> bhi; *hi = ahi >> blo; }
        else { *lo = 0; *hi = ahi; }
        break;
    case UK_OP_DIV: case UK_OP_DIVI:
        /* 除数区间含 0 时定义结果 0 入集, 下界回 0; 否则 alo/bhi */
        *lo = blo ? alo / bhi : 0;
        *hi = blo ? ahi / blo : ahi;
        break;
    case UK_OP_MOD: case UK_OP_MODI:
        *lo = 0; *hi = bhi ? bhi - 1 : 0;
        if (*hi > ahi) *hi = ahi;
        break;
    default:
        *lo = 0; *hi = 0xffffffffu;
        break;
    }
}

/* 常量集像集 (第十一阶段): 两操作数集均已知时逐对精确求值去重,
 * 超 UK_UKL_CSET_MAX 或任一未知 -> 未知集 (n=0)。单点求值复用
 * 区间二元运算的回绕/除零定义语义, 与 VM 一致。 */
static uint8_t uk_ukl_cset_binop(uint32_t op, const uint32_t *a,
                                 uint8_t an, const uint32_t *b,
                                 uint8_t bn, uint32_t *dst) {
    uint8_t n = 0, i, j, k;
    if (!an || !bn) return 0;
    for (i = 0; i < an; i++)
        for (j = 0; j < bn; j++) {
            uint32_t lo, hi;
            int seen = 0;
            uk_ukl_interval_binop(op, a[i], a[i], b[j], b[j], &lo, &hi);
            for (k = 0; k < n; k++) if (dst[k] == lo) seen = 1;
            if (seen) continue;
            if (n >= UK_UKL_CSET_MAX) return 0;
            dst[n++] = lo;
        }
    return n;
}
static void uk_ukl_cset_bounds(const uint32_t *set, uint8_t n,
                               uint32_t *lo, uint32_t *hi) {
    uint8_t i;
    *lo = *hi = set[0];
    for (i = 1; i < n; i++) {
        if (set[i] < *lo) *lo = set[i];
        if (set[i] > *hi) *hi = set[i];
    }
}

/* 指令正常完成后的状态 (不含边调整)。 */
static void uk_ukl_transfer(const uint32_t *code, uint32_t pc,
                            const uk_ukl_astate *in, uk_ukl_astate *out) {
    uint32_t w0 = code[2 * pc];
    int32_t imm = (int32_t)code[2 * pc + 1];
    uint32_t op = w0 & 0xff, a = (w0 >> 8) & 0xff,
             b = (w0 >> 16) & 0xff, c = (w0 >> 24) & 0xff;
    uint32_t lo, hi;
    *out = *in;
    out->updates = 0;
    switch (op) {
    case UK_OP_LOADI:
        uk_ukl_state_set(out, a, a == 8 ? UK_TY_CAP : UK_TY_INT,
                         (uint32_t)imm, (uint32_t)imm);
        break;
    case UK_OP_MOV:
        uk_ukl_state_set_cset(out, a, in->ty[b], in->lo[b], in->hi[b],
                              in->cset[b], in->cset_n[b]);
        uk_ukl_kbits_merge(&out->kones[a], &out->kzeros[a],
                           in->kones[b], in->kzeros[b]);
        break;
    case UK_OP_ADD: case UK_OP_SUB: case UK_OP_MUL: case UK_OP_AND:
    case UK_OP_OR: case UK_OP_XOR: case UK_OP_SHL: case UK_OP_SHR:
    case UK_OP_DIV: case UK_OP_MOD: {
        uint8_t ty;
        uk_ukl_interval_binop(op, in->lo[b], in->hi[b], in->lo[c],
                              in->hi[c], &lo, &hi);
        if (in->ty[b] == UK_TY_CAP && in->lo[c] == in->hi[c])
            ty = UK_TY_CAP;
        else if (in->ty[c] == UK_TY_CAP && in->lo[b] == in->hi[b] &&
                 (op == UK_OP_ADD || op == UK_OP_OR || op == UK_OP_XOR ||
                  op == UK_OP_AND))
            ty = UK_TY_CAP;
        else if (in->ty[b] == UK_TY_INT && in->ty[c] == UK_TY_INT)
            ty = UK_TY_INT;
        else if (in->ty[b] == UK_TY_FLAGS || in->ty[c] == UK_TY_FLAGS)
            ty = UK_TY_INT;
        else
            ty = UK_TY_TOP;
        {
            uint32_t img[UK_UKL_CSET_MAX], ko, kz;
            uint8_t imgn = uk_ukl_cset_binop(op, in->cset[b],
                                             in->cset_n[b], in->cset[c],
                                             in->cset_n[c], img);
            if (imgn) uk_ukl_cset_bounds(img, imgn, &lo, &hi);
            uk_ukl_state_set_cset(out, a, ty, lo, hi, img, imgn);
            uk_ukl_kbits_binop(op, in->kones[b], in->kzeros[b],
                               in->kones[c], in->kzeros[c],
                               in->lo[c], in->hi[c], &ko, &kz);
            uk_ukl_kbits_merge(&out->kones[a], &out->kzeros[a], ko, kz);
        }
        break;
    }
    case UK_OP_ADDI: case UK_OP_SUBI: case UK_OP_MULI: case UK_OP_DIVI:
    case UK_OP_MODI: case UK_OP_ANDI: case UK_OP_ORI: case UK_OP_XORI: {
        uint8_t ty = in->ty[b] == UK_TY_CAP ? UK_TY_CAP :
                     in->ty[b] == UK_TY_INT ? UK_TY_INT :
                     in->ty[b] == UK_TY_FLAGS ? UK_TY_INT : UK_TY_TOP;
        uint32_t img[UK_UKL_CSET_MAX], immv = (uint32_t)imm;
        uint8_t imgn;
        uk_ukl_interval_binop(op, in->lo[b], in->hi[b], immv, immv,
                              &lo, &hi);
        imgn = uk_ukl_cset_binop(op, in->cset[b], in->cset_n[b],
                                 &immv, 1, img);
        if (imgn) uk_ukl_cset_bounds(img, imgn, &lo, &hi);
        uk_ukl_state_set_cset(out, a, ty, lo, hi, img, imgn);
        {
            uint32_t ko, kz;
            uk_ukl_kbits_binop(op, in->kones[b], in->kzeros[b],
                               immv, ~immv, immv, immv, &ko, &kz);
            uk_ukl_kbits_merge(&out->kones[a], &out->kzeros[a], ko, kz);
        }
        break;
    }
    case UK_OP_CMP: {
        /* flags 像集: 两操作数集已知时逐对 sign 求值 (至多 3 值) */
        uint32_t img[UK_UKL_CSET_MAX];
        uint8_t imgn = 0, i, j, k;
        if (in->cset_n[a] && in->cset_n[b]) {
            for (i = 0; i < in->cset_n[a]; i++)
                for (j = 0; j < in->cset_n[b]; j++) {
                    int32_t x = (int32_t)in->cset[a][i];
                    int32_t y = (int32_t)in->cset[b][j];
                    uint32_t v = (uint32_t)(x < y ? -1 : (x > y ? 1 : 0));
                    int seen = 0;
                    for (k = 0; k < imgn; k++)
                        if (img[k] == v) seen = 1;
                    if (!seen) img[imgn++] = v;
                }
        }
        if (imgn) {
            uk_ukl_cset_bounds(img, imgn, &lo, &hi);
            uk_ukl_state_set_cset(out, 14, UK_TY_FLAGS, lo, hi,
                                  img, imgn);
        } else {
            uk_ukl_state_set(out, 14, UK_TY_FLAGS, 0, 0xffffffffu);
        }
        out->cmp_a = (int8_t)a;
        out->cmp_b = (int8_t)b;
        break;
    }
    case UK_OP_PUSH:
        /* 抽象栈: 精确深度 <64 存槽; 超深/不精确 widen 未知栈 */
        if (uk_ukl_astack_exact(in) && in->shi < UK_UKL_ASTACK_MAX) {
            uint8_t j;
            out->sty[in->shi] = in->ty[a];
            out->slo_v[in->shi] = in->lo[a];
            out->shi_v[in->shi] = in->hi[a];
            out->scset_n[in->shi] = in->cset_n[a];
            for (j = 0; j < in->cset_n[a]; j++)
                out->scset[in->shi][j] = in->cset[a][j];
            out->skones[in->shi] = in->kones[a];
            out->skzeros[in->shi] = in->kzeros[a];
        } else {
            out->sunknown = 1;
        }
        out->slo = in->slo < UK_UKL_STACK_MAX ? in->slo + 1 : in->slo;
        out->shi = in->shi < UK_UKL_STACK_MAX + 1 ? in->shi + 1 : in->shi;
        break;
    case UK_OP_POP:
        /* 精确深度 >0 恢复槽位类型/区间 (pop 派生 r8 可证 CAP);
         * 否则 TOP 保守 (空栈/未知栈/异深度 join 后) */
        if (uk_ukl_astack_exact(in) && in->shi > 0) {
            uint32_t d = in->shi - 1;
            uk_ukl_state_set_cset(out, a, in->sty[d], in->slo_v[d],
                                  in->shi_v[d], in->scset[d],
                                  in->scset_n[d]);
            uk_ukl_kbits_merge(&out->kones[a], &out->kzeros[a],
                               in->skones[d], in->skzeros[d]);
        } else {
            uk_ukl_state_set(out, a, UK_TY_TOP, 0, 0xffffffffu);
        }
        out->slo = in->slo ? in->slo - 1 : 0;
        out->shi = in->shi ? in->shi - 1 : 0;
        break;
    case UK_OP_LOAD: case UK_OP_LOADW:
        uk_ukl_state_set(out, a, UK_TY_INT, 0, 0xffffffffu);
        break;
    case UK_OP_SYSCALL:
        uk_ukl_state_set(out, 0, UK_TY_INT, 0, 0xffffffffu);
        break;
    default:
        break;  /* nop/跳转/call/ret/store/storew/halt: 无寄存器写 */
    }
}

/* 条件跳转边区间精化: 最近 cmp rA,rB 且一侧单点时收紧另一侧。
 * 返回 0 = 边不可行 (不传播)。 */
static int uk_ukl_refine_cond(const uint32_t *code, uint32_t pc, int taken,
                              uk_ukl_astate *s) {
    uint32_t op = code[2 * pc] & 0xff;
    int ra = s->cmp_a, rb = s->cmp_b;
    uint32_t r, v;
    int swapped = 0;
    if (ra < 0 || rb < 0) return 1;
    /* 常量集 x 常量集关系精化 (第十二阶段): cmp 双侧均为多值集时
     * 按边关系存在性过滤双侧 (保留有满足对的值), 任一侧过滤为空
     * 即边不可行。实际执行对必满足边关系, 故过滤 sound。ra==rb
     * 自比较不走此路 (保持双边可行, join 多值集抽象不塌缩)。 */
    if (ra != rb && s->cset_n[ra] && s->cset_n[rb]) {
        enum { R_LT, R_LE, R_GT, R_GE, R_EQ, R_NE } rel;
        uint32_t ka[UK_UKL_CSET_MAX], kb[UK_UKL_CSET_MAX];
        uint8_t na = 0, nb = 0, i, j;
        int pos = taken != 0;
        switch (op) {
        case UK_OP_JZ:  rel = pos ? R_EQ : R_NE; break;
        case UK_OP_JNZ: rel = pos ? R_NE : R_EQ; break;
        case UK_OP_JG:  rel = pos ? R_GT : R_LE; break;
        case UK_OP_JL:  rel = pos ? R_LT : R_GE; break;
        default: return 1;
        }
        for (i = 0; i < s->cset_n[ra]; i++) {
            int32_t x = (int32_t)s->cset[ra][i];
            for (j = 0; j < s->cset_n[rb]; j++) {
                int32_t y = (int32_t)s->cset[rb][j];
                int ok = rel == R_EQ ? x == y :
                         rel == R_NE ? x != y :
                         rel == R_LT ? x < y :
                         rel == R_LE ? x <= y :
                         rel == R_GT ? x > y : x >= y;
                if (ok) { ka[na++] = s->cset[ra][i]; break; }
            }
        }
        for (j = 0; j < s->cset_n[rb]; j++) {
            int32_t y = (int32_t)s->cset[rb][j];
            for (i = 0; i < s->cset_n[ra]; i++) {
                int32_t x = (int32_t)s->cset[ra][i];
                int ok = rel == R_EQ ? x == y :
                         rel == R_NE ? x != y :
                         rel == R_LT ? x < y :
                         rel == R_LE ? x <= y :
                         rel == R_GT ? x > y : x >= y;
                if (ok) { kb[nb++] = s->cset[rb][j]; break; }
            }
        }
        if (!na || !nb) return 0;
        s->cset_n[ra] = na; s->cset_n[rb] = nb;
        for (i = 0; i < na; i++) s->cset[ra][i] = ka[i];
        for (j = 0; j < nb; j++) s->cset[rb][j] = kb[j];
        uk_ukl_cset_bounds(ka, na, &s->lo[ra], &s->hi[ra]);
        uk_ukl_cset_bounds(kb, nb, &s->lo[rb], &s->hi[rb]);
        {
            uint32_t ko, kz;
            uk_ukl_kbits_from_set(ka, na, &ko, &kz);
            uk_ukl_kbits_merge(&s->kones[ra], &s->kzeros[ra], ko, kz);
            uk_ukl_kbits_from_set(kb, nb, &ko, &kz);
            uk_ukl_kbits_merge(&s->kones[rb], &s->kzeros[rb], ko, kz);
        }
        if (ra == 8 && uk_ukl_cap_set_all_registered(ka, na))
            s->ty[ra] = UK_TY_CAP;
        if (rb == 8 && uk_ukl_cap_set_all_registered(kb, nb))
            s->ty[rb] = UK_TY_CAP;
        return 1;
    }
    /* 常量集 x 已知位双侧精化 (第十六阶段 D): 一侧常量集、
     * 另一侧无常量集时枚举已知位可能值逐对存在性过滤双侧
     * (含双侧均非单点, 此前整边不精化)。不可精化 (自由位
     * >8 等) 回退下方单点/区间路径不冒充。 */
    if (ra != rb && ((s->cset_n[ra] != 0) != (s->cset_n[rb] != 0))) {
        enum { D_LT, D_LE, D_GT, D_GE, D_EQ, D_NE } rel;
        int pos = taken != 0;
        int set_is_a = s->cset_n[ra] != 0;
        uint32_t sr = set_is_a ? (uint32_t)ra : (uint32_t)rb;
        uint32_t kr = set_is_a ? (uint32_t)rb : (uint32_t)ra;
        uint32_t kept_set[UK_UKL_CSET_MAX], kept_k[UK_UKL_CSET_MAX];
        uint32_t olo, ohi, ko, kz;
        uint8_t ksn = 0, kkn = 0, i;
        int rc;
        switch (op) {
        case UK_OP_JZ:  rel = pos ? D_EQ : D_NE; break;
        case UK_OP_JNZ: rel = pos ? D_NE : D_EQ; break;
        case UK_OP_JG:  rel = pos ? D_GT : D_LE; break;
        case UK_OP_JL:  rel = pos ? D_LT : D_GE; break;
        default: return 1;
        }
        rc = uk_ukl_refine_cset_kbits(
            s->cset[sr], s->cset_n[sr], set_is_a, (int)rel,
            s->kones[kr], s->kzeros[kr], s->lo[kr], s->hi[kr],
            kept_set, &ksn, &olo, &ohi, &ko, &kz, kept_k, &kkn);
        if (rc == 0) return 0;
        if (rc == 1) {
            uint32_t so, sz;
            s->cset_n[sr] = ksn;
            for (i = 0; i < ksn; i++) s->cset[sr][i] = kept_set[i];
            uk_ukl_cset_bounds(kept_set, ksn, &s->lo[sr], &s->hi[sr]);
            uk_ukl_kbits_from_set(kept_set, ksn, &so, &sz);
            uk_ukl_kbits_merge(&s->kones[sr], &s->kzeros[sr], so, sz);
            s->lo[kr] = olo; s->hi[kr] = ohi;
            s->kones[kr] = ko; s->kzeros[kr] = kz;
            if (kkn) {
                s->cset_n[kr] = kkn;
                for (i = 0; i < kkn; i++) s->cset[kr][i] = kept_k[i];
            }
            if (sr == 8 && uk_ukl_cap_set_all_registered(kept_set, ksn))
                s->ty[sr] = UK_TY_CAP;
            if (kr == 8 && kkn &&
                uk_ukl_cap_set_all_registered(kept_k, kkn))
                s->ty[kr] = UK_TY_CAP;
            return 1;
        }
    }
    /* 已知位 x 已知位双侧精化 (第十七阶段 B): 双侧均无
     * 常量集时枚举双侧可能值逐对存在性过滤双侧 (含双侧
     * 均非单点, 此前整边不精化)。不可精化 (自由位总和
     * >12 等) 回退下方单点/区间路径不冒充。 */
    if (ra != rb && !s->cset_n[ra] && !s->cset_n[rb]) {
        enum { K_LT, K_LE, K_GT, K_GE, K_EQ, K_NE } rel;
        int pos = taken != 0;
        uint32_t kept_a[UK_UKL_CSET_MAX], kept_b[UK_UKL_CSET_MAX];
        uint32_t alo, ahi, ao, az, blo, bhi, bo, bz;
        uint8_t kan = 0, kbn = 0, i;
        int rc;
        switch (op) {
        case UK_OP_JZ:  rel = pos ? K_EQ : K_NE; break;
        case UK_OP_JNZ: rel = pos ? K_NE : K_EQ; break;
        case UK_OP_JG:  rel = pos ? K_GT : K_LE; break;
        case UK_OP_JL:  rel = pos ? K_LT : K_GE; break;
        default: return 1;
        }
        rc = uk_ukl_refine_kbits_kbits(
            s->kones[ra], s->kzeros[ra], s->lo[ra], s->hi[ra],
            s->kones[rb], s->kzeros[rb], s->lo[rb], s->hi[rb],
            (int)rel,
            &alo, &ahi, &ao, &az, kept_a, &kan,
            &blo, &bhi, &bo, &bz, kept_b, &kbn);
        if (rc == 0) return 0;
        if (rc == 1) {
            s->lo[ra] = alo; s->hi[ra] = ahi;
            s->kones[ra] = ao; s->kzeros[ra] = az;
            s->lo[rb] = blo; s->hi[rb] = bhi;
            s->kones[rb] = bo; s->kzeros[rb] = bz;
            if (kan) {
                s->cset_n[ra] = kan;
                for (i = 0; i < kan; i++) s->cset[ra][i] = kept_a[i];
            }
            if (kbn) {
                s->cset_n[rb] = kbn;
                for (i = 0; i < kbn; i++) s->cset[rb][i] = kept_b[i];
            }
            if (ra == 8 && kan &&
                uk_ukl_cap_set_all_registered(kept_a, kan))
                s->ty[ra] = UK_TY_CAP;
            if (rb == 8 && kbn &&
                uk_ukl_cap_set_all_registered(kept_b, kbn))
                s->ty[rb] = UK_TY_CAP;
            return 1;
        }
    }
    /* 区间 x 区间双侧精化 (第十八阶段): 双侧均无常量集、
     * 均非单点且已知位双侧精化不可用 (上方 rc=-1 落到此处)
     * 时解析收紧双侧区间并合并区间派生已知位; 边不可行
     * 剪除。跨符号半区序关系回退下方单点/区间路径不冒充。
     * 单点侧不走此路 (下方已知位枚举精化更强)。 */
    if (ra != rb && !s->cset_n[ra] && !s->cset_n[rb] &&
        s->lo[ra] < s->hi[ra] && s->lo[rb] < s->hi[rb]) {
        enum { I_LT, I_LE, I_GT, I_GE, I_EQ, I_NE } rel;
        int pos = taken != 0;
        uint32_t alo, ahi, blo, bhi, ko, kz;
        int rc;
        switch (op) {
        case UK_OP_JZ:  rel = pos ? I_EQ : I_NE; break;
        case UK_OP_JNZ: rel = pos ? I_NE : I_EQ; break;
        case UK_OP_JG:  rel = pos ? I_GT : I_LE; break;
        case UK_OP_JL:  rel = pos ? I_LT : I_GE; break;
        default: return 1;
        }
        rc = uk_ukl_refine_interval_interval(
            s->lo[ra], s->hi[ra], s->lo[rb], s->hi[rb], (int)rel,
            &alo, &ahi, &blo, &bhi);
        if (rc == 0) return 0;
        if (rc == 1) {
            s->lo[ra] = alo; s->hi[ra] = ahi;
            s->lo[rb] = blo; s->hi[rb] = bhi;
            uk_ukl_kbits_from_interval(alo, ahi, &ko, &kz);
            uk_ukl_kbits_merge(&s->kones[ra], &s->kzeros[ra], ko, kz);
            uk_ukl_kbits_from_interval(blo, bhi, &ko, &kz);
            uk_ukl_kbits_merge(&s->kones[rb], &s->kzeros[rb], ko, kz);
            if (ra == 8 && uk_ukl_cap_interval_class(alo, ahi) > 0)
                s->ty[ra] = UK_TY_CAP;
            if (rb == 8 && uk_ukl_cap_interval_class(blo, bhi) > 0)
                s->ty[rb] = UK_TY_CAP;
            return 1;
        }
    }
    if (s->lo[rb] == s->hi[rb] && ra != rb) { r = (uint32_t)ra; v = s->lo[rb]; }
    else if (s->lo[ra] == s->hi[ra] && ra != rb) {
        r = (uint32_t)rb; v = s->lo[ra]; swapped = 1;
    } else return 1;
    /* flags = sign(cmp_a - cmp_b); 未 swapped 时 r 与 v 比较,
     * swapped 时 v 与 r 比较 (符号取反)。 */
    {
        /* 条件翻译为 r 与 v 的关系 (flags=sign(cmp_a-cmp_b);
         * 未 swapped 比较 r-v, swapped 比较 v-r)。 */
        enum { REL_LT, REL_LE, REL_GT, REL_GE, REL_EQ, REL_NE } rel;
        int pos = taken != 0;
        switch (op) {
        case UK_OP_JZ:  rel = pos ? REL_EQ : REL_NE; break;
        case UK_OP_JNZ: rel = pos ? REL_NE : REL_EQ; break;
        case UK_OP_JG:  /* expr>0 / fall expr<=0 */
            rel = swapped ? (pos ? REL_LT : REL_GE)
                          : (pos ? REL_GT : REL_LE);
            break;
        case UK_OP_JL:  /* expr<0 / fall expr>=0 */
            rel = swapped ? (pos ? REL_GT : REL_LE)
                          : (pos ? REL_LT : REL_GE);
            break;
        default: return 1;
        }
        /* 常量集按关系过滤 (第十一阶段): 集精确, 过滤为空即边
         * 不可行; 过滤后区间收紧到集包络再走下方区间精化。
         * 有符号关系逐值按 int32 比较, 不受非负半区限制。 */
        if (s->cset_n[r]) {
            uint32_t kept[UK_UKL_CSET_MAX];
            uint8_t kn = 0, i;
            for (i = 0; i < s->cset_n[r]; i++) {
                int32_t x = (int32_t)s->cset[r][i], y = (int32_t)v;
                int ok = rel == REL_EQ ? x == y :
                         rel == REL_NE ? x != y :
                         rel == REL_LT ? x < y :
                         rel == REL_LE ? x <= y :
                         rel == REL_GT ? x > y : x >= y;
                if (ok) kept[kn++] = s->cset[r][i];
            }
            if (!kn) return 0;
            s->cset_n[r] = kn;
            for (i = 0; i < kn; i++) s->cset[r][i] = kept[i];
            uk_ukl_cset_bounds(kept, kn, &s->lo[r], &s->hi[r]);
            {
                uint32_t ko, kz;
                uk_ukl_kbits_from_set(kept, kn, &ko, &kz);
                uk_ukl_kbits_merge(&s->kones[r], &s->kzeros[r], ko, kz);
            }
        }
        /* 已知位枚举精化 (第十五阶段 D): 无常量集且自由位
         * <=8 时枚举可能值按边关系过滤 (含 NE/序关系有符号
         * 全域, 不受非负半区限制); 空集边不可行, 保留
         * <=4 物化常量集。不可精化回退下方旧区间精化。 */
        if (!s->cset_n[r]) {
            uint32_t kept[UK_UKL_CSET_MAX], olo, ohi, ko, kz;
            uint8_t kn = 0;
            int rc = uk_ukl_kbits_refine_rel(
                s->kones[r], s->kzeros[r], s->lo[r], s->hi[r],
                (int)rel, v, &olo, &ohi, &ko, &kz, kept, &kn);
            if (rc == 0) return 0;
            if (rc == 1) {
                uint8_t i;
                s->lo[r] = olo; s->hi[r] = ohi;
                s->kones[r] = ko; s->kzeros[r] = kz;
                if (kn) {
                    s->cset_n[r] = kn;
                    for (i = 0; i < kn; i++) s->cset[r][i] = kept[i];
                    if (r == 8 &&
                        uk_ukl_cap_set_all_registered(kept, kn))
                        s->ty[r] = UK_TY_CAP;
                }
                return 1;
            }
        }
        if (rel == REL_EQ) {
            if (v < s->lo[r] || v > s->hi[r]) return 0;
            s->lo[r] = s->hi[r] = v;
            s->kones[r] = v; s->kzeros[r] = ~v;
            return 1;
        }
        if (rel == REL_NE) {
            uint32_t ko, kz;
            if (s->lo[r] == v && s->hi[r] == v) return 0;
            if (s->lo[r] == v) s->lo[r] = v + 1;
            if (s->hi[r] == v) s->hi[r] = v - 1;
            uk_ukl_kbits_from_interval(s->lo[r], s->hi[r], &ko, &kz);
            uk_ukl_kbits_merge(&s->kones[r], &s->kzeros[r], ko, kz);
            return 1;
        }
        /* 有符号序关系: 仅 r 区间与 v 均在非负半区时收紧 */
        if (v >= 0x80000000u || s->hi[r] >= 0x80000000u) return 1;
        switch (rel) {
        case REL_LT:
            if (v == 0 || s->lo[r] >= v) return 0;
            if (s->hi[r] > v - 1) s->hi[r] = v - 1;
            break;
        case REL_LE:
            if (s->lo[r] > v) return 0;
            if (s->hi[r] > v) s->hi[r] = v;
            break;
        case REL_GT:
            if (s->hi[r] <= v) return 0;
            if (s->lo[r] < v + 1) s->lo[r] = v + 1;
            break;
        case REL_GE:
            if (s->hi[r] < v) return 0;
            if (s->lo[r] < v) s->lo[r] = v;
            break;
        default: break;
        }
        {
            uint32_t ko, kz;
            uk_ukl_kbits_from_interval(s->lo[r], s->hi[r], &ko, &kz);
            uk_ukl_kbits_merge(&s->kones[r], &s->kzeros[r], ko, kz);
        }
        return 1;
    }
}

/* 结构层: opcode/form 寄存器/跳转目标 (与 ukernel.c ukl_verify 同义,
 * 此处复用以便独立层自足; 集成时可只跑其一)。 */
static int uk_ukl_structural_check(const uint32_t *code, uint32_t ncode,
                                   char *err, size_t errcap) {
    uint32_t i;
    if (ncode > UK_UKL_VERIFY_MAX_NCODE) {
        if (err && errcap)
            snprintf(err, errcap, "ukl verify: ncode %u over limit", ncode);
        return -1;
    }
    for (i = 0; i < ncode; i++) {
        uint32_t w0 = code[2 * i];
        int32_t imm = (int32_t)code[2 * i + 1];
        unsigned op = w0 & 0xff, ra = (w0 >> 8) & 0xff,
                 rb = (w0 >> 16) & 0xff, rc = (w0 >> 24) & 0xff;
        int bad = 0;
        if (op >= UK_OP_MAX) {
            if (err && errcap)
                snprintf(err, errcap, "ukl verify: pc=%u bad opcode %u",
                         i, op);
            return -1;
        }
        switch (uk_ukl_op_form[op]) {
        case 1: case 7: bad = ra >= 16; break;
        case 2: case 4: bad = ra >= 16 || rb >= 16; break;
        case 3: bad = ra >= 16 || rb >= 16 || rc >= 16; break;
        case 5:
            if (imm < 0 || (uint32_t)imm >= ncode) {
                if (err && errcap)
                    snprintf(err, errcap,
                             "ukl verify: pc=%u jump target %d out of [0,%u)",
                             i, imm, ncode);
                return -1;
            }
            break;
        default: break;
        }
        if (bad) {
            if (err && errcap)
                snprintf(err, errcap,
                         "ukl verify: pc=%u register out of range", i);
            return -1;
        }
    }
    return 0;
}

/* AI 核心: 成功返回 states 数组 (调用方 free), 失败 NULL 并填 err。
 * handlers 可为 NULL (无 handler)。 */
static uk_ukl_astate *uk_ukl_ai_run(const uint32_t *code, uint32_t ncode,
                                     const uk_ukl_handler_table *handlers,
                                     int zero_init,
                                     char *err, size_t errcap) {
    uk_ukl_astate *states;
    uint32_t *queue, qhead = 0, qcount = 0;
    uint8_t *inqueue;
    uint32_t i;
    uint32_t thr[8192];
    uint32_t nthr = 0;
    /* widening 阈值: 程序 imm 常量 + 0/1/2/栈界 */
    {
        static const uint32_t seed[] = {0, 1, 2, 256, 257};
        uint32_t j;
        for (j = 0; j < 5; j++) thr[nthr++] = seed[j];
        for (i = 0; i < ncode && nthr < 8192; i++) {
            uint32_t v = code[2 * i + 1];
            int seen = 0;
            for (j = 0; j < nthr; j++) if (thr[j] == v) seen = 1;
            if (!seen) thr[nthr++] = v;
        }
    }
    if (uk_ukl_structural_check(code, ncode, err, errcap)) return NULL;
    if (handlers) {
        for (i = 0; i < handlers->n; i++)
            if (!handlers->h[i].resolved) {
                if (err && errcap)
                    snprintf(err, errcap,
                             "ukl verify: handler %u unresolved", i);
                return NULL;
            }
    }
    states = (uk_ukl_astate *)calloc(ncode ? ncode : 1, sizeof(*states));
    queue = (uint32_t *)malloc((ncode ? ncode : 1) * sizeof(uint32_t));
    inqueue = (uint8_t *)calloc(ncode ? ncode : 1, 1);
    if (!states || !queue || !inqueue) {
        free(states); free(queue); free(inqueue);
        if (err && errcap) snprintf(err, errcap, "ukl verify: out of memory");
        return NULL;
    }
    if (ncode == 0) { free(queue); free(inqueue); return states; }
    uk_ukl_state_init(&states[0], zero_init);
    queue[0] = 0; qcount = 1; inqueue[0] = 1;
    while (qcount) {
        uint32_t pc = queue[qhead];
        uint32_t k;
        qhead = (qhead + 1) % ncode;
        qcount--;
        inqueue[pc] = 0;
        if (states[pc].updates < 255) states[pc].updates++;
        for (k = 0;; k++) {
            uint32_t succ, tag;
            int kind;
            uk_ukl_astate out;
            if (!uk_ukl_succ(code, ncode, handlers, pc, UK_EDGE_MODE_AI,
                             k, &succ, &kind, &tag))
                break;
            if (kind == UK_EDGE_EXC) {
                out = states[pc];
                out.updates = 0;
                uk_ukl_state_set(&out, 0, UK_TY_INT, tag, tag);
                uk_ukl_state_set(&out, 1, UK_TY_INT, pc, pc);
                uk_ukl_state_set(&out, 2, UK_TY_TOP, 0, 0xffffffffu);
                out.cmp_a = out.cmp_b = -1;
            } else if (kind == UK_EDGE_CALL_TARGET) {
                out = states[pc];
                out.updates = 0;
                /* 返回地址槽 UNKNOWN, 其下 caller 槽位保留 */
                if (uk_ukl_astack_exact(&out) &&
                    out.shi < UK_UKL_ASTACK_MAX) {
                    out.sty[out.shi] = UK_TY_TOP;
                    out.slo_v[out.shi] = 0;
                    out.shi_v[out.shi] = 0xffffffffu;
                    out.scset_n[out.shi] = 0;   /* 返回地址集未知 */
                    out.skones[out.shi] = out.skzeros[out.shi] = 0;
                } else {
                    out.sunknown = 1;
                }
                out.slo = out.slo < UK_UKL_STACK_MAX ? out.slo + 1 : out.slo;
                out.shi = out.shi < UK_UKL_STACK_MAX + 1 ? out.shi + 1
                                                         : out.shi;
            } else if (kind == UK_EDGE_CALL_FALL) {
                int r;
                out = states[pc];
                out.updates = 0;
                for (r = 0; r < 16; r++) {
                    out.ty[r] = UK_TY_TOP;
                    out.lo[r] = 0;
                    out.hi[r] = 0xffffffffu;
                    out.cset_n[r] = 0;   /* call 返回派生集未知 */
                    out.kones[r] = out.kzeros[r] = 0;
                }
                out.sunknown = 1;  /* callee 栈效应任意, 槽位未知 */
                out.cmp_a = out.cmp_b = -1;
            } else {
                uk_ukl_transfer(code, pc, &states[pc], &out);
                if (kind == UK_EDGE_COND_TAKEN &&
                    !uk_ukl_refine_cond(code, pc, 1, &out))
                    continue;
                if (kind == UK_EDGE_COND_FALL &&
                    !uk_ukl_refine_cond(code, pc, 0, &out))
                    continue;
            }
            if (uk_ukl_state_join(&states[succ], &out, thr, nthr) &&
                !inqueue[succ]) {
                queue[(qhead + qcount) % ncode] = succ;
                qcount++;
                inqueue[succ] = 1;
            }
        }
    }
    free(queue); free(inqueue);
    return states;
}

/* covered: 该 pc 的 trap 已被 handler 覆盖 (异常边存在), 栈溢出/
 * 下溢可能不再是严格错误, 降为 info (定义语义同 div_zero)。 */
static void uk_ukl_report_finding_ex(uk_ukl_verify_report *rep, int kind,
                                     uint32_t pc, int strict, int covered) {
    int is_error = strict && !covered &&
        kind != UK_FIND_RET_EMPTY && kind != UK_FIND_UNREACHABLE &&
        kind != UK_FIND_DIV_ZERO;
    rep->finding_counts[kind]++;
    if (kind == UK_FIND_DIV_ZERO || covered) rep->infos++;
    else if (is_error) rep->errors++;
    else rep->warnings++;
    if (rep->first_finding_kind == UK_FIND_NONE) {
        rep->first_finding_kind = kind;
        rep->first_finding_pc = pc;
    }
}
static void uk_ukl_report_finding(uk_ukl_verify_report *rep, int kind,
                                  uint32_t pc, int strict) {
    uk_ukl_report_finding_ex(rep, kind, pc, strict, 0);
}

/* 类型层验证。返回 0 通过 (audit 恒通过结构层外), -1 拒绝
 * (结构错误/handler 未解析/严格模式 error>0)。 */
static int uk_ukl_verify_typed(const uint32_t *code, uint32_t ncode,
                               const uk_ukl_handler_table *handlers,
                               int strict, int zero_init,
                               uk_ukl_verify_report *rep,
                               char *err, size_t errcap) UK_UKL_TAG_UNUSED;
static int uk_ukl_verify_typed(const uint32_t *code, uint32_t ncode,
                               const uk_ukl_handler_table *handlers,
                               int strict, int zero_init,
                               uk_ukl_verify_report *rep,
                               char *err, size_t errcap) {
    uk_ukl_astate *states;
    uint32_t pc;
    memset(rep, 0, sizeof(*rep));
    if (err && errcap) err[0] = 0;
    states = uk_ukl_ai_run(code, ncode, handlers, zero_init, err, errcap);
    if (!states) return -1;
    for (pc = 0; pc < ncode; pc++) {
        const uk_ukl_astate *s = &states[pc];
        uint32_t w0 = code[2 * pc];
        int32_t imm = (int32_t)code[2 * pc + 1];
        uint32_t op = w0 & 0xff, a = (w0 >> 8) & 0xff,
                 b = (w0 >> 16) & 0xff, c = (w0 >> 24) & 0xff;
        uint32_t mask, tid;
        if (!s->visited) {
            rep->unreachable_pcs++;
            uk_ukl_report_finding(rep, UK_FIND_UNREACHABLE, pc, strict);
            continue;
        }
        rep->reachable_pcs++;
        if (s->shi > rep->max_stack_hi) rep->max_stack_hi = s->shi;
        mask = uk_ukl_op_trap_mask(op);
        for (tid = 1; tid < 32; tid++) {
            uint32_t target;
            if (!(mask & (1u << tid))) continue;
            if (uk_ukl_tag_dispatch(handlers, tid, pc, &target))
                rep->exception_edges++;
            else
                rep->uncaught_traps++;
        }
        /* 写 r14 非 cmp (store/push/cmp 读 r14 不算) */
        if (op != UK_OP_CMP && uk_ukl_dest_reg(op, a) == 14)
            uk_ukl_report_finding(rep, UK_FIND_FLAGS_CLOBBER, pc, strict);
        switch (op) {
        case UK_OP_SYSCALL:
            rep->syscalls++;
            if (s->cset_n[8]) {
                /* 多值 cap 集逐值查登记 (第十一阶段): 全登记即
                 * 已知, 含未登记值判 cap_unregistered 不判 unknown */
                rep->syscalls_cap_known++;
                if (!uk_ukl_cap_set_all_registered(s->cset[8],
                                                   s->cset_n[8]))
                    uk_ukl_report_finding(rep, UK_FIND_CAP_UNREGISTERED,
                                          pc, strict);
            } else if (s->lo[8] == s->hi[8]) {
                rep->syscalls_cap_known++;
                if (!uk_ukl_cap_find(s->lo[8]))
                    uk_ukl_report_finding(rep, UK_FIND_CAP_UNREGISTERED,
                                          pc, strict);
            } else if (uk_ukl_cap_interval_class(s->lo[8], s->hi[8]) > 0) {
                /* 区间能力证明 (第十二阶段): 集已 widen 但窄区间
                 * 逐值全登记, 能力可证 */
                rep->syscalls_cap_known++;
            } else if (uk_ukl_cap_interval_class(s->lo[8], s->hi[8]) < 0) {
                /* 窄区间全未登记: 确定未登记, 不误判 unknown */
                rep->syscalls_cap_known++;
                uk_ukl_report_finding(rep, UK_FIND_CAP_UNREGISTERED,
                                      pc, strict);
            } else if (uk_ukl_kbits_cap_class(s->kones[8],
                                              s->kzeros[8]) > 0) {
                /* 已知位枚举全登记 (第十四阶段): 稀疏掩码选择器
                 * 区间混合但可能值集全登记, 能力可证 */
                rep->syscalls_cap_known++;
            } else if (uk_ukl_kbits_cap_class(s->kones[8],
                                              s->kzeros[8]) < 0) {
                rep->syscalls_cap_known++;
                uk_ukl_report_finding(rep, UK_FIND_CAP_UNREGISTERED,
                                      pc, strict);
            } else {
                uk_ukl_report_finding(rep, UK_FIND_CAP_UNKNOWN, pc, strict);
            }
            break;
        case UK_OP_JZ: case UK_OP_JNZ: case UK_OP_JG: case UK_OP_JL:
            if (s->ty[14] != UK_TY_FLAGS)
                uk_ukl_report_finding(rep, UK_FIND_FLAGS_UNSET, pc, strict);
            break;
        case UK_OP_LOAD: case UK_OP_STORE:
        case UK_OP_LOADW: case UK_OP_STOREW:
            if (s->ty[b] == UK_TY_CAP || s->ty[b] == UK_TY_FLAGS)
                uk_ukl_report_finding(rep, UK_FIND_CAP_AS_ADDR, pc, strict);
            break;
        case UK_OP_CALL: case UK_OP_PUSH:
            if (s->shi >= UK_UKL_STACK_MAX) {
                uint32_t tgt;
                uk_ukl_report_finding_ex(rep, UK_FIND_STACK_OVERFLOW,
                    pc, strict,
                    uk_ukl_tag_dispatch(handlers, UK_TAG_STACK_OVERFLOW,
                                        pc, &tgt));
            }
            break;
        case UK_OP_POP:
            if (s->slo == 0) {
                uint32_t tgt;
                uk_ukl_report_finding_ex(rep, UK_FIND_STACK_UNDERFLOW,
                    pc, strict,
                    uk_ukl_tag_dispatch(handlers, UK_TAG_STACK_UNDERFLOW,
                                        pc, &tgt));
            }
            break;
        case UK_OP_RET:
            if (s->slo == 0)
                uk_ukl_report_finding(rep, UK_FIND_RET_EMPTY, pc, strict);
            break;
        case UK_OP_DIV: case UK_OP_MOD:
            if (s->lo[c] == 0)
                uk_ukl_report_finding(rep, UK_FIND_DIV_ZERO, pc, strict);
            break;
        case UK_OP_DIVI: case UK_OP_MODI:
            if (imm == 0)
                uk_ukl_report_finding(rep, UK_FIND_DIV_ZERO, pc, strict);
            break;
        default:
            break;
        }
        /* FLAGS 作算术操作数 */
        if (op >= UK_OP_ADD && op <= UK_OP_MOD &&
            (s->ty[b] == UK_TY_FLAGS || s->ty[c] == UK_TY_FLAGS))
            uk_ukl_report_finding(rep, UK_FIND_FLAGS_OPERAND, pc, strict);
        if (op >= UK_OP_ADDI && op <= UK_OP_XORI && s->ty[b] == UK_TY_FLAGS)
            uk_ukl_report_finding(rep, UK_FIND_FLAGS_OPERAND, pc, strict);
    }
    free(states);
    if (strict && rep->errors) {
        if (err && errcap)
            snprintf(err, errcap,
                     "ukl verify: type layer %u errors, first %s at pc=%u",
                     rep->errors,
                     uk_ukl_finding_name(rep->first_finding_kind),
                     rep->first_finding_pc);
        return -1;
    }
    return 0;
}

/* ---- 第十二阶段: 需求集推断/审计 (legacy 迁移债工具面) ----
 * 由类型层 AI 推断模块实际 syscall 能力需求集: 常量集逐值入集,
 * 集 widen 后窄区间全登记逐值展开入集 (过近似, 迁移声明取超集
 * sound), 其余 syscall 计 unknown 不静默省略。推断集升序去重。
 * 供 legacy 无头模块生成 caps= 迁移头、带头模块审计声明是否覆盖
 * 实际需求 (未声明需求在执行期只得 -ENOSYS, 加载期可先抓)。
 * 本 API 已落地并由门禁真跑; ukernel.c 加载路径接线 (带头审计
 * 强制) 待集成者, 不冒充运行时已强制。 */
typedef struct {
    uint32_t caps[UK_UKL_MAX_CAPS];   /* 推断需求集, 升序去重 */
    uint32_t ncaps;
    uint32_t syscalls;                /* 可达 syscall 点数 */
    uint32_t unknown_syscalls;        /* 需求不可证的 syscall 点数 */
    int overflow;                     /* 需求集超 UK_UKL_MAX_CAPS 截断 */
} uk_ukl_demand;

static void uk_ukl_demand_add(uk_ukl_demand *d, uint32_t cap) {
    uint32_t i;
    for (i = 0; i < d->ncaps; i++)
        if (d->caps[i] == cap) return;
    if (d->ncaps >= UK_UKL_MAX_CAPS) { d->overflow = 1; return; }
    d->caps[d->ncaps++] = cap;
}

/* 返回 0 推断完成 (unknown 已计数), 1 需求集溢出截断 (不精确),
 * -1 结构/handler 错误。 */
static int uk_ukl_infer_demand(const uint32_t *code, uint32_t ncode,
                               const uk_ukl_handler_table *handlers,
                               uk_ukl_demand *d,
                               char *err, size_t errcap) UK_UKL_TAG_UNUSED;
static int uk_ukl_infer_demand(const uint32_t *code, uint32_t ncode,
                               const uk_ukl_handler_table *handlers,
                               uk_ukl_demand *d,
                               char *err, size_t errcap) {
    uk_ukl_astate *states;
    uint32_t pc, i, j;
    memset(d, 0, sizeof(*d));
    states = uk_ukl_ai_run(code, ncode, handlers, 1, err, errcap);
    if (!states) return -1;
    for (pc = 0; pc < ncode; pc++) {
        const uk_ukl_astate *s = &states[pc];
        if (!s->visited || (code[2 * pc] & 0xff) != UK_OP_SYSCALL)
            continue;
        d->syscalls++;
        if (s->cset_n[8]) {
            for (i = 0; i < s->cset_n[8]; i++)
                uk_ukl_demand_add(d, s->cset[8][i]);
        } else if (s->lo[8] == s->hi[8]) {
            uk_ukl_demand_add(d, s->lo[8]);
        } else if (uk_ukl_cap_interval_class(s->lo[8], s->hi[8]) > 0) {
            uint32_t v;
            for (v = s->lo[8];; v++) {
                uk_ukl_demand_add(d, v);
                if (v == s->hi[8]) break;
            }
        } else if (uk_ukl_kbits_cap_class(s->kones[8],
                                          s->kzeros[8]) > 0) {
            /* 已知位枚举全登记 (第十四阶段): 逐可能值入需求集
             * (过近似超集, 迁移声明 sound) */
            uint32_t freeb = ~(s->kones[8] | s->kzeros[8]), sub;
            for (sub = freeb;; sub = (sub - 1) & freeb) {
                uk_ukl_demand_add(d, s->kones[8] | sub);
                if (!sub) break;
            }
        } else {
            d->unknown_syscalls++;
        }
    }
    free(states);
    for (i = 1; i < d->ncaps; i++) {   /* 插入排序升序 */
        uint32_t v = d->caps[i];
        for (j = i; j > 0 && d->caps[j - 1] > v; j--)
            d->caps[j] = d->caps[j - 1];
        d->caps[j] = v;
    }
    return d->overflow ? 1 : 0;
}

/* 审计带头声明 vs 推断需求: 返回 0 声明覆盖全部可证需求且无
 * unknown/溢出 (声明超集允许, unused 计数), 1 未声明需求或
 * unknown/溢出 (声明不可证覆盖), -1 无头/未声明 caps/坏参。
 * undeclared/unused 出参可为 NULL。 */
static int uk_ukl_audit_demand(const uk_ukl_header *h,
                               const uk_ukl_demand *d,
                               uint32_t *undeclared, uint32_t *unused)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_audit_demand(const uk_ukl_header *h,
                               const uk_ukl_demand *d,
                               uint32_t *undeclared, uint32_t *unused) {
    uint32_t i, j, und = 0, unu = 0;
    if (!h || !d || !h->present || !h->caps_declared) return -1;
    for (i = 0; i < d->ncaps; i++) {
        int found = 0;
        for (j = 0; j < h->ncaps; j++)
            if (h->caps[j] == d->caps[i]) found = 1;
        if (!found) und++;
    }
    for (i = 0; i < h->ncaps; i++) {
        int found = 0;
        for (j = 0; j < d->ncaps; j++)
            if (d->caps[j] == h->caps[i]) found = 1;
        if (!found) unu++;
    }
    if (undeclared) *undeclared = und;
    if (unused) *unused = unu;
    return (und || d->unknown_syscalls || d->overflow) ? 1 : 0;
}

/* ---- 第十三阶段: 需求头生成 (legacy 迁移债工具面闭环) ----
 * 由推断需求生成带头迁移行 ".ukl UKL1 major=1 features=1 cost=2
 * caps=..."; ncaps=0 生成 caps=none。unknown_syscalls/overflow
 * 时拒绝生成 (返回 1, buf 清空): 不完整头会把可证外需求静默
 * 变成执行期 -ENOSYS, 与 legacy 语义不一致, 不冒充可迁移。
 * 返回 0 成功, 1 需求不可证完整, -1 坏参, -2 缓冲不足
 * (失败时 buf[0]=0, 不留半截头)。生成头可被 uk_ukl_parse_header
 * 回读且 uk_ukl_audit_demand 对同一需求判 0 (门禁往返实测)。
 * 本 API 只生成文本, 不回写 examples 语料、不改运行时接受
 * 无头 legacy 的语义; 回写/强制裁决仍在集成者。 */
static int uk_ukl_demand_header(const uk_ukl_demand *d,
                                char *buf, size_t cap) UK_UKL_TAG_UNUSED;
static int uk_ukl_demand_header(const uk_ukl_demand *d,
                                char *buf, size_t cap) {
    size_t len = 0;
    uint32_t i;
    int w;
    if (!d || !buf || !cap) return -1;
    buf[0] = 0;
    if (d->unknown_syscalls || d->overflow ||
        d->ncaps > UK_UKL_MAX_CAPS)
        return 1;
    /* 第十四阶段: 需求含未登记能力时拒绝生成——生成头会被
     * uk_ukl_check_granted 加载拒绝, 不是可迁移头; 探测语义
     * 保留 (排除未登记) 的裁决在集成者, 此处不静默排除。 */
    for (i = 0; i < d->ncaps; i++)
        if (!uk_ukl_cap_find(d->caps[i])) return 1;
    w = snprintf(buf, cap, ".ukl UKL1 major=%u features=%u cost=%u caps=",
                 UK_UKL_MAJOR, UK_UKL_FEATURE_CAP_DEMAND,
                 UK_UKL_COST_VERSION);
    if (w < 0 || (size_t)w >= cap) { buf[0] = 0; return -2; }
    len = (size_t)w;
    if (!d->ncaps) {
        w = snprintf(buf + len, cap - len, "none\n");
        if (w < 0 || (size_t)w >= cap - len) { buf[0] = 0; return -2; }
        return 0;
    }
    for (i = 0; i < d->ncaps; i++) {
        w = snprintf(buf + len, cap - len, i ? ",%u" : "%u", d->caps[i]);
        if (w < 0 || (size_t)w >= cap - len) { buf[0] = 0; return -2; }
        len += (size_t)w;
    }
    w = snprintf(buf + len, cap - len, "\n");
    if (w < 0 || (size_t)w >= cap - len) { buf[0] = 0; return -2; }
    return 0;
}

/* 推断 + 生成一站式: 返回 0 成功 (buf 为迁移头, demand 出参可
 * 为 NULL), 1 需求不可证完整拒绝生成, -1 结构/handler 错误,
 * -2 缓冲不足。 */
static int uk_ukl_infer_demand_header(const uint32_t *code, uint32_t ncode,
                                      const uk_ukl_handler_table *handlers,
                                      char *buf, size_t cap,
                                      uk_ukl_demand *demand,
                                      char *err, size_t errcap)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_infer_demand_header(const uint32_t *code, uint32_t ncode,
                                      const uk_ukl_handler_table *handlers,
                                      char *buf, size_t cap,
                                      uk_ukl_demand *demand,
                                      char *err, size_t errcap) {
    uk_ukl_demand d;
    int rc;
    if (!buf || !cap) return -1;
    buf[0] = 0;
    rc = uk_ukl_infer_demand(code, ncode, handlers, &d, err, errcap);
    if (demand) *demand = d;
    if (rc < 0) return -1;
    if (rc > 0 || d.unknown_syscalls) return 1;
    return uk_ukl_demand_header(&d, buf, cap);
}

/* ---- 第十四阶段: 需求审计一站式 (legacy 接线面) ----
 * 推断需求 + 与带头声明审计单调用, 供加载路径接线者直接用:
 * 返回 0 声明覆盖全部可证需求, 1 未声明/unknown/溢出 (声明
 * 不可证覆盖), -1 结构错误或无头/未声明 caps。demand 出参可
 * 为 NULL (仍填 undeclared/unused)。本 API 不改运行时接受
 * 无头 legacy 的语义, 接线裁决仍在集成者。 */
static int uk_ukl_audit_module_demand(const uint32_t *code, uint32_t ncode,
                                      const uk_ukl_handler_table *handlers,
                                      const uk_ukl_header *h,
                                      uk_ukl_demand *demand,
                                      uint32_t *undeclared,
                                      uint32_t *unused,
                                      char *err, size_t errcap)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_audit_module_demand(const uint32_t *code, uint32_t ncode,
                                      const uk_ukl_handler_table *handlers,
                                      const uk_ukl_header *h,
                                      uk_ukl_demand *demand,
                                      uint32_t *undeclared,
                                      uint32_t *unused,
                                      char *err, size_t errcap) {
    uk_ukl_demand d;
    int rc = uk_ukl_infer_demand(code, ncode, handlers, &d, err, errcap);
    if (demand) *demand = d;
    if (rc < 0) return -1;
    return uk_ukl_audit_demand(h, &d, undeclared, unused);
}

/* ---- F1: 燃料上界 ---- */
static uint32_t uk_ukl_bound_insn_cost(uint32_t op, uint32_t max_cap_cost) {
    if (op == UK_OP_SYSCALL)
        return max_cap_cost ? max_cap_cost : UK_UKL_COST_CAP_CEIL;
    return uk_ukl_insn_cost(op, 0);
}

/* 无环 CFG 最长路径上界。返回 0 有界 (*bound), 1 可达环 UNBOUNDED,
 * -1 错误。max_cap_cost: syscall 成本上界 (头 caps 最大档, legacy
 * 传 0 按封顶 8192)。前提: 栈纪律 (ret 回到某 call 返回点)。 */
static int uk_ukl_fuel_bound(const uint32_t *code, uint32_t ncode,
                             const uk_ukl_handler_table *handlers,
                             uint32_t max_cap_cost, uint64_t *bound,
                             char *err, size_t errcap) UK_UKL_TAG_UNUSED;
static int uk_ukl_fuel_bound(const uint32_t *code, uint32_t ncode,
                             const uk_ukl_handler_table *handlers,
                             uint32_t max_cap_cost, uint64_t *bound,
                             char *err, size_t errcap) {
    uint8_t *color;            /* 0 未访 1 栈中 2 完成 */
    uint64_t *best;
    uint32_t *stack_pc, *stack_k;
    uint32_t sp = 0;
    if (uk_ukl_structural_check(code, ncode, err, errcap)) return -1;
    if (ncode == 0) { *bound = 0; return 0; }
    color = (uint8_t *)calloc(ncode, 1);
    best = (uint64_t *)calloc(ncode, sizeof(uint64_t));
    stack_pc = (uint32_t *)malloc(ncode * sizeof(uint32_t));
    stack_k = (uint32_t *)malloc(ncode * sizeof(uint32_t));
    if (!color || !best || !stack_pc || !stack_k) {
        free(color); free(best); free(stack_pc); free(stack_k);
        if (err && errcap) snprintf(err, errcap, "ukl bound: out of memory");
        return -1;
    }
    color[0] = 1;
    stack_pc[0] = 0; stack_k[0] = 0; sp = 1;
    while (sp) {
        uint32_t pc = stack_pc[sp - 1];
        uint32_t succ, tag;
        int kind;
        if (uk_ukl_succ(code, ncode, handlers, pc, UK_EDGE_MODE_TRACE,
                        stack_k[sp - 1], &succ, &kind, &tag)) {
            stack_k[sp - 1]++;
            if (color[succ] == 1) {
                if (err && errcap)
                    snprintf(err, errcap,
                             "ukl bound: reachable cycle at pc=%u", succ);
                free(color); free(best); free(stack_pc); free(stack_k);
                return 1;
            }
            if (color[succ] == 0) {
                color[succ] = 1;
                stack_pc[sp] = succ; stack_k[sp] = 0; sp++;
            }
        } else {
            uint64_t b = 0;
            uint32_t k;
            for (k = 0;; k++) {
                uint32_t s2, t2;
                int kd2;
                if (!uk_ukl_succ(code, ncode, handlers, pc,
                                 UK_EDGE_MODE_TRACE, k, &s2, &kd2, &t2))
                    break;
                if (best[s2] > b) b = best[s2];
            }
            best[pc] = uk_ukl_bound_insn_cost(code[2 * pc] & 0xff,
                                              max_cap_cost) + b;
            color[pc] = 2;
            sp--;
        }
    }
    *bound = best[0];
    free(color); free(best); free(stack_pc); free(stack_k);
    return 0;
}

/* 势函数证书验证: Φ(pc)=base[pc]+coef*r_counter。
 * 前提 zero_init (入口寄存器 0), 区间由 AI 提供。
 * 返回 0 证书成立 (*bound=Φ(入口)), -1 不成立/错误。 */
static int uk_ukl_fuel_cert_check(const uint32_t *code, uint32_t ncode,
                                  const uk_ukl_handler_table *handlers,
                                  uint32_t max_cap_cost,
                                  uint32_t counter_reg, uint64_t coef,
                                  const uint64_t *base, uint64_t *bound,
                                  char *err, size_t errcap) UK_UKL_TAG_UNUSED;
static int uk_ukl_fuel_cert_check(const uint32_t *code, uint32_t ncode,
                                  const uk_ukl_handler_table *handlers,
                                  uint32_t max_cap_cost,
                                  uint32_t counter_reg, uint64_t coef,
                                  const uint64_t *base, uint64_t *bound,
                                  char *err, size_t errcap) {
    uk_ukl_astate *states;
    uint32_t pc;
    if (counter_reg >= 16 || coef > (1ull << 20)) {
        if (err && errcap)
            snprintf(err, errcap, "ukl cert: bad counter/coef");
        return -1;
    }
    states = uk_ukl_ai_run(code, ncode, handlers, 1, err, errcap);
    if (!states) return -1;
    for (pc = 0; pc < ncode; pc++) {
        uint32_t op, a, b;
        int32_t imm;
        uint64_t cost, lhs_min;
        uint32_t k;
        int have_succ = 0;
        if (!states[pc].visited) continue;
        if (base[pc] > (1ull << 60)) {
            if (err && errcap)
                snprintf(err, errcap, "ukl cert: base too large pc=%u", pc);
            free(states);
            return -1;
        }
        op = code[2 * pc] & 0xff;
        a = (code[2 * pc] >> 8) & 0xff;
        b = (code[2 * pc] >> 16) & 0xff;
        imm = (int32_t)code[2 * pc + 1];
        cost = uk_ukl_bound_insn_cost(op, max_cap_cost);
        lhs_min = base[pc] + coef * states[pc].lo[counter_reg];
        for (k = 0;; k++) {
            uint32_t succ, tag;
            int kind;
            uint64_t rhs;
            if (!uk_ukl_succ(code, ncode, handlers, pc, UK_EDGE_MODE_TRACE,
                             k, &succ, &kind, &tag))
                break;
            have_succ = 1;
            if (base[succ] > (1ull << 60)) {
                if (err && errcap)
                    snprintf(err, errcap,
                             "ukl cert: base too large pc=%u", succ);
                free(states);
                return -1;
            }
            /* succ 处计数器值 x' 与本 pc x 的关系分情形:
             * delta: x'=x+delta (须区间内不回绕);
             * const: x'=const; interval: x'<=hi_bound 独立上界。 */
            if (kind == UK_EDGE_EXC && counter_reg <= 2) {
                uint32_t v = counter_reg == 0 ? tag :
                             counter_reg == 1 ? pc : 0;
                if (counter_reg == 2) {
                    rhs = cost + base[succ] + coef * 0xffffffffull;
                } else {
                    rhs = cost + base[succ] + coef * v;
                }
                if (lhs_min < rhs) goto fail;
            } else if (kind != UK_EDGE_EXC && a == counter_reg &&
                       (op == UK_OP_ADDI || op == UK_OP_SUBI) &&
                       b == counter_reg) {
                int64_t delta = op == UK_OP_ADDI ? imm : -(int64_t)imm;
                int64_t need;
                if ((int64_t)states[pc].lo[counter_reg] + delta < 0 ||
                    (int64_t)states[pc].hi[counter_reg] + delta >
                        0xffffffffll) {
                    if (err && errcap)
                        snprintf(err, errcap,
                                 "ukl cert: counter wrap possible pc=%u",
                                 pc);
                    free(states);
                    return -1;
                }
                /* base[pc] >= cost + base[succ] + coef*delta */
                need = (int64_t)cost + (int64_t)base[succ] +
                       (int64_t)coef * delta;
                if (need > 0 && base[pc] < (uint64_t)need) goto fail;
            } else if (kind != UK_EDGE_EXC && a == counter_reg &&
                       op == UK_OP_LOADI) {
                rhs = cost + base[succ] + coef * (uint32_t)imm;
                if (lhs_min < rhs) goto fail;
            } else if (kind != UK_EDGE_EXC && a == counter_reg &&
                       op == UK_OP_MOV) {
                rhs = cost + base[succ] + coef * states[pc].hi[b];
                if (lhs_min < rhs) goto fail;
            } else if (kind != UK_EDGE_EXC &&
                       uk_ukl_dest_reg(op, a) == (int)counter_reg) {
                /* 计数器被写为区间值: 用 transfer 后区间上界 */
                uk_ukl_astate out;
                uk_ukl_transfer(code, pc, &states[pc], &out);
                rhs = cost + base[succ] + coef * out.hi[counter_reg];
                if (lhs_min < rhs) goto fail;
            } else {
                /* 计数器不变 (含 call 目标边/ret 边/异常边 counter>2) */
                if (base[pc] < cost + base[succ]) goto fail;
            }
            continue;
          fail:
            if (err && errcap)
                snprintf(err, errcap,
                         "ukl cert: potential violated pc=%u -> %u",
                         pc, succ);
            free(states);
            return -1;
        }
        if (!have_succ && lhs_min < cost) {
            if (err && errcap)
                snprintf(err, errcap,
                         "ukl cert: terminal potential too small pc=%u", pc);
            free(states);
            return -1;
        }
    }
    *bound = ncode ? base[0] + coef * states[0].lo[counter_reg] : 0;
    free(states);
    return 0;
}


/* ---- 燃料上界证书指令 (.fuelcert) 解析 + 校验 ---- */
typedef struct {
    int present;
    uint32_t counter_reg;
    uint64_t coef;
    uint64_t *base;          /* 逐 pc 势函数 base[pc], 堆分配 */
    uint32_t nbase, capbase;
    uint64_t bound;          /* validate 后填: Phi(入口) */
    int bound_valid;
} uk_ukl_fuel_cert;

static void uk_ukl_fuel_cert_free(uk_ukl_fuel_cert *c) UK_UKL_TAG_UNUSED;
static void uk_ukl_fuel_cert_free(uk_ukl_fuel_cert *c) {
    if (!c) return;
    free(c->base);
    memset(c, 0, sizeof(*c));
}

static int uk_ukl_cert_reject(char *err, size_t cap, const char *what,
                              const char *detail) {
    if (err && cap)
        snprintf(err, cap, "ukl fuelcert reject: %.120s %.120s", what,
                 detail ? detail : "");
    return -1;
}

/* 无符号数: 首字符须数字 (拒符号), 全串消费, 上限 limit。 */
static int uk_ukl_parse_u64(const char *val, uint64_t limit, uint64_t *out) {
    char *end;
    unsigned long long v;
    if (!*val || *val < '0' || *val > '9') return -1;
    v = strtoull(val, &end, 0);
    if (*end || v > limit) return -1;
    *out = (uint64_t)v;
    return 0;
}

static int uk_ukl_cert_add_base(uk_ukl_fuel_cert *c, char *val,
                                char *err, size_t errcap) {
    char *p = val;
    if (!*p) return uk_ukl_cert_reject(err, errcap, "empty base", "");
    for (;;) {
        char *comma = strchr(p, ',');
        uint64_t v;
        if (comma) *comma = 0;
        if (uk_ukl_parse_u64(p, 1ull << 60, &v))
            return uk_ukl_cert_reject(err, errcap, "bad base value", p);
        if (c->nbase >= UK_UKL_VERIFY_MAX_NCODE)
            return uk_ukl_cert_reject(err, errcap, "base too long", "");
        if (c->nbase == c->capbase) {
            uint32_t nc = c->capbase ? c->capbase * 2 : 64;
            uint64_t *nb = (uint64_t *)realloc(c->base,
                                               nc * sizeof(uint64_t));
            if (!nb)
                return uk_ukl_cert_reject(err, errcap, "out of memory", "");
            c->base = nb; c->capbase = nc;
        }
        c->base[c->nbase++] = v;
        if (!comma) break;
        p = comma + 1;
        if (!*p)
            return uk_ukl_cert_reject(err, errcap,
                                      "trailing comma in base", val);
    }
    return 0;
}

/* 解析 .fuelcert 行 (可续接)。无指令 present=0 返回 0; 畸形一律
 * fail-closed 返回 -1 (调用方 rc=126 并 free cert)。 */
static int uk_ukl_parse_fuel_cert(const char *text, uk_ukl_fuel_cert *c,
                                  char *err, size_t errcap)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_parse_fuel_cert(const char *text, uk_ukl_fuel_cert *c,
                                  char *err, size_t errcap) {
    const char *p = text;
    memset(c, 0, sizeof(*c));
    if (err && errcap) err[0] = 0;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        const char *q = p;
        while (q < p + len && (*q == ' ' || *q == '\t')) q++;
        if ((size_t)(p + len - q) >= 9 && !strncmp(q, ".fuelcert", 9) &&
            (q + 9 == p + len || q[9] == ' ' || q[9] == '\t' ||
             q[9] == '\r')) {
            char *line, *s, *semi, *tok, *save = NULL;
            int have_counter = 0, have_coef = 0, have_base = 0;
            int first = !c->present;
            if (len > (1u << 20))
                return uk_ukl_cert_reject(err, errcap, "line too long", "");
            line = (char *)malloc(len + 1);
            if (!line)
                return uk_ukl_cert_reject(err, errcap, "out of memory", "");
            memcpy(line, p, len); line[len] = 0;
            s = line;
            while (*s == ' ' || *s == '\t') s++;
            semi = strchr(s, ';'); if (semi) *semi = 0;
            tok = strtok_r(s + 9, " \t\r", &save);
            for (; tok; tok = strtok_r(NULL, " \t\r", &save)) {
                char *eq = strchr(tok, '=');
                char *val;
                if (!eq || eq == tok) {
                    free(line);
                    return uk_ukl_cert_reject(err, errcap,
                                              "malformed field", tok);
                }
                *eq = 0; val = eq + 1;
                if (!*val) {
                    free(line);
                    return uk_ukl_cert_reject(err, errcap,
                                              "empty value", tok);
                }
                if (!strcmp(tok, "counter")) {
                    uint64_t v;
                    if (!first || have_counter ||
                        (val[0] != 'r' && val[0] != 'R') ||
                        uk_ukl_parse_u64(val + 1, 15, &v)) {
                        free(line);
                        return uk_ukl_cert_reject(err, errcap,
                            "bad/duplicate counter (want r0..r15, first "
                            "line only)", val);
                    }
                    have_counter = 1;
                    c->counter_reg = (uint32_t)v;
                } else if (!strcmp(tok, "coef")) {
                    uint64_t v;
                    if (!first || have_coef ||
                        uk_ukl_parse_u64(val, 1ull << 20, &v)) {
                        free(line);
                        return uk_ukl_cert_reject(err, errcap,
                            "bad/duplicate coef (first line only)", val);
                    }
                    have_coef = 1;
                    c->coef = v;
                } else if (!strcmp(tok, "base")) {
                    if (have_base) {
                        free(line);
                        return uk_ukl_cert_reject(err, errcap,
                                                  "duplicate field", tok);
                    }
                    have_base = 1;
                    if (uk_ukl_cert_add_base(c, val, err, errcap)) {
                        free(line);
                        return -1;
                    }
                } else {
                    free(line);
                    return uk_ukl_cert_reject(err, errcap,
                                              "unknown field", tok);
                }
            }
            free(line);
            if (!have_base || (first && (!have_counter || !have_coef)))
                return uk_ukl_cert_reject(err, errcap,
                    "missing counter/coef/base", "");
            c->present = 1;
        }
        p = eol ? eol + 1 : p + len;
    }
    return 0;
}

/* 证书校验: base 个数须 == ncode, 势函数逐边成立, bound <= 燃料
 * 预算。syscall 成本上界按 AI 已知 r8 单点精确档, 未知按封顶。
 * 无证书返回 0; 不成立 fail-closed -1 (rc=126)。 */
static int uk_ukl_fuel_cert_validate(uk_ukl_fuel_cert *c,
                                     const uint32_t *code, uint32_t ncode,
                                     const uk_ukl_handler_table *handlers,
                                     uint64_t fuel_budget,
                                     char *err, size_t errcap)
    UK_UKL_TAG_UNUSED;
static int uk_ukl_fuel_cert_validate(uk_ukl_fuel_cert *c,
                                     const uint32_t *code, uint32_t ncode,
                                     const uk_ukl_handler_table *handlers,
                                     uint64_t fuel_budget,
                                     char *err, size_t errcap) {
    uk_ukl_astate *states;
    uint32_t pc, max_cap_cost = 0;
    uint64_t bound = 0;
    if (!c->present) return 0;
    if (c->nbase != ncode) {
        char b[96];
        snprintf(b, sizeof(b), "base count %u != ncode %u",
                 c->nbase, ncode);
        return uk_ukl_cert_reject(err, errcap, "base count mismatch", b);
    }
    states = uk_ukl_ai_run(code, ncode, handlers, 1, err, errcap);
    if (!states) return -1;
    for (pc = 0; pc < ncode; pc++) {
        uint32_t cost;
        if (!states[pc].visited) continue;
        if ((code[2 * pc] & 0xff) != UK_OP_SYSCALL) continue;
        /* 多值 cap 集按集内最大档 (第十一阶段); 集 widen 后窄区间
         * 按区间内最大档 (第十二阶段); 过宽区间按封顶 */
        cost = states[pc].cset_n[8]
             ? uk_ukl_cap_set_max_cost(states[pc].cset[8],
                                       states[pc].cset_n[8])
             : states[pc].lo[8] == states[pc].hi[8]
             ? uk_ukl_cap_cost(states[pc].lo[8])
             : uk_ukl_cap_interval_max_cost(states[pc].lo[8],
                                            states[pc].hi[8]);
        /* 已知位枚举档 (第十四阶段): 与区间档同为 sound 上界,
         * 取小者 (稀疏选择器不按区间内重档/封顶高估) */
        {
            uint32_t kc = uk_ukl_kbits_cap_max_cost(states[pc].kones[8],
                                                    states[pc].kzeros[8]);
            if (kc < cost) cost = kc;
        }
        if (cost > max_cap_cost) max_cap_cost = cost;
    }
    free(states);
    if (uk_ukl_fuel_cert_check(code, ncode, handlers, max_cap_cost,
                               c->counter_reg, c->coef, c->base,
                               &bound, err, errcap))
        return -1;
    c->bound = bound;
    c->bound_valid = 1;
    if (bound > fuel_budget) {
        char b[128];
        snprintf(b, sizeof(b), "bound=%llu fuel budget=%llu",
                 (unsigned long long)bound,
                 (unsigned long long)fuel_budget);
        return uk_ukl_cert_reject(err, errcap,
                                  "cert bound exceeds fuel budget", b);
    }
    return 0;
}

#endif /* UK_UKL_TAG_INC */
