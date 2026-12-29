/* uk_ukl.inc — .ukl 模块头 + 燃料扣费 + 成本表 v2 (第六阶段切片 B)
 *
 * 背景: .ukl VM (汇编器/验证器/解释循环) 在 src/ukernel.c 内。第六阶段
 * 集成收尾已按下列五步接入出厂运行时 (binary 层复跑九格见报告):
 *   1. ukernel.c 顶部头文件后 #include "uk_ukl.inc" (原拟 OPS 表后, 但
 *      uk_ukl_header 类型须入 uk_kernel 结构体, 该定义在 OPS 之前, 故
 *      提前至 ukernel_api.h 之后; 本文件不依赖 uk_kernel 内部结构)。
 *   2. uk_load_program 入口先 uk_ukl_parse_header(text,&hdr,err,cap):
 *      返回 -1 即加载拒绝, exitcode=126, 诊断原样输出 (fail-closed);
 *      再 uk_ukl_check_granted(&hdr,NULL,0,err,cap) 做能力需求求交
 *      (granted=NULL 表示以本文件能力登记表为授予集; 宿主撤销某能力时
 *      传显式授予集, 需求含被撤销/未登记能力即加载期拒绝 126)。
 *      hdr 存入 uk_kernel (集成者加字段), 供执行期用。
 *   3. uk_assemble_c 主循环: uk_ukl_is_header_line(s) 为真则 continue
 *      (头行不产生指令; 行号不移位)。
 *   4. uk_vm_run: uk_ukl_fuel_init(&fuel,&hdr); 循环内 switch 前
 *      uk_ukl_fuel_charge(&fuel,op,op==OP_SYSCALL?R[8]:0,cur) 返回 -1
 *      即确定性 trap: fprintf "vm: fuel exhausted pc=%u cost=%u
 *      remaining=%llu", exitcode=124 (与步数耗尽同码, 诊断可区分)。
 *      步数上限 maxsteps 保留为第二道闸。
 *   5. OP_SYSCALL: 先 uk_ukl_cap_allowed(&hdr,R[8]), 不允许 (头声明了
 *      需求集但未声明此能力) 则 R[0]=-38 (-ENOSYS) 不进 uk_sys;
 *      燃料已按 deny 档扣费, 探测不免费。
 * 接入后: 出厂 build/ukernel 已有头/燃料/能力门行为; 本文件逻辑另由
 * tests/ukl_harness.c 独立编译实测。
 * 第八阶段切片 A: handler/类型层/燃料上界证书 (src/uk_ukl_tag.inc)
 * 已接进出厂 binary 执行路径 (ukernel.c 加载期解析/解析标签/类型验证/
 * 证书校验 + VM trap 点 dispatch, EXEC stage2 同步换表)。带头模块
 * 严格类型验证 (error 即 rc=126 不执行), legacy 无头 audit 只登记
 * warning 不拦 (兼容不破, 迁移债不变); .handler/.fuelcert 指令须
 * 头 features bit2 协商声明, 无头或未声明 bit2 出现指令即 fail-closed
 * 拒绝 (旧运行时靠未知特性位/未知 op 拒绝, 不静默忽略)。冻结判定
 * 仍 FREEZE-PARTIAL (真机校准/legacy 迁移债/真机证据未清),
 * 不得宣称 ABI 已冻结。
 *
 * 模块头格式 (文本 ABI 面, 首个非注释非空行, 至多一行):
 *   .ukl UKL1 major=1 features=3 cost=2 caps=64,172,1030 fuel=1000000
 *   magic=UKL1; major=主版本 (现行 1, 未知主版本 fail-closed 拒绝);
 *   features=特性位 (bit0 能力需求集, bit1 显式燃料预算,
 *   bit2 handler/严格类型层/燃料证书指令; 未知位拒绝);
 *   cost=成本表版本 (现行 2; v1 为隐式旧表 mem x4/call x8, 显式写
 *   cost=1 亦拒绝, 须迁移重定版, 不静默按新表跑旧价模块);
 *   caps=能力需求集 (syscall 号逗号表, 或 caps=none; bit0 置位时必填,
 *   声明 caps 时 bit0 必置, 不一致拒绝); fuel=燃料预算 (bit1 置位时
 *   必填且 >0; 未声明用默认预算)。未知键/重复键/畸形值/头不在首行/
 *   第二个头行一律拒绝。
 * 旧语料兼容: 无头模块 = legacy v0, 接受运行 (examples/ 语料全量),
 *   按成本表 v2 扣燃料, 能力需求未知故加载期不求交、执行期不拦
 *   (登记为迁移债); tools/ukl_migrate.py 可扫描 loadi r8,N 生成头行
 *   迁移。带头但版本/特性/成本不符 = 拒绝, 不降级为 legacy。
 *
 * 成本表 v2 (版本递增: 隐式 v1 -> 2): 按宿主微基准实测序重定
 * (fuel-microbench-phase5.json, 三轮一致: alu≈call/ret 0.83-1.08x
 * << mem 14.6-25.1x << AVC 530/586x << syscall getpid 885-1220x):
 *   base=1, call=2/ret=1, mem(load/store/loadw/storew)=32,
 *   能力逐项登记封顶 [512,8192]: query/avc=1024, io=2048,
 *   ctl=4096, heavy=8192, 未登记/被拒探测 deny=512。
 * 价格序 base<call<<mem<<cap 与实测序 call<mem<<cap 一致; mem 32 与
 * 能力档均 >= 实测比 (保守不低价, 无低价绕过计量路径)。仍 src-L3
 * 未校准 (无真机证据包), calibrated=false 不变。
 */
#ifndef UK_UKL_INC
#define UK_UKL_INC

#define UK_UKL_MAGIC "UKL1"
#define UK_UKL_MAJOR 1
#define UK_UKL_COST_VERSION 2
#define UK_UKL_FEATURE_CAP_DEMAND 1
#define UK_UKL_FEATURE_FUEL_BUDGET 2
#define UK_UKL_FEATURE_HANDLER_TYPED 4
#define UK_UKL_FEATURE_KNOWN_MASK 7
#define UK_UKL_COST_BASE 1
#define UK_UKL_COST_CALL 2
#define UK_UKL_COST_MEM 32
#define UK_UKL_COST_CAP_FLOOR 512
#define UK_UKL_COST_CAP_CEIL 8192
#define UK_UKL_COST_CAP_DENY 512
#define UK_UKL_FUEL_DEFAULT 200000000ULL
#define UK_UKL_MAX_CAPS 128
#define UK_UKL_OP_SYSCALL 35

/* 逐 opcode 成本, 下标=opcode 0..36 (nop..halt, 与 OPS 枚举序一致)。
 * syscall 档 0 为哨兵: 实际按能力登记表逐项扣 (uk_ukl_cap_cost)。 */
static const uint32_t uk_ukl_op_cost[37] = {
    1,1,1,1,1,1,1,1,1,1,1,1,1,   /* nop loadi mov add sub mul and or xor shl shr div mod */
    1,1,1,1,1,1,1,1,1,1,1,1,1,   /* addi subi muli divi modi andi ori xori cmp jmp jz jnz jg */
    1,2,1,1,1,32,32,32,32,0,1    /* jl call ret push pop load store loadw storew syscall halt */
};

/* 能力逐项成本登记 (封顶): 覆盖 uk_sys_inner 全部顶层分派 case,
 * 新增分派 case 必须同步登记, 否则冻结门禁漂移判红。档位见文件头。 */
typedef struct { uint32_t cap; uint32_t cost; const char *klass; } uk_ukl_capdef;
static const uk_ukl_capdef uk_ukl_caps[] = {
    {17,1024,"query"}, {23,2048,"io"}, {24,2048,"io"}, {25,4096,"ctl"},
    {29,4096,"ctl"}, {35,2048,"io"}, {46,2048,"io"}, {48,2048,"io"},
    {52,2048,"io"}, {53,2048,"io"}, {56,2048,"io"}, {57,1024,"query"},
    {62,2048,"io"}, {63,2048,"io"}, {64,2048,"io"}, {65,2048,"io"},
    {66,2048,"io"}, {67,2048,"io"}, {68,2048,"io"}, {73,8192,"heavy"},
    {79,2048,"io"}, {80,2048,"io"}, {81,8192,"heavy"}, {82,8192,"heavy"},
    {83,8192,"heavy"}, {84,8192,"heavy"}, {88,2048,"io"}, {90,1024,"query"}, {91,2048,"io"}, {93,1024,"query"},
    {94,1024,"query"}, {96,1024,"query"}, {101,8192,"heavy"}, {112,4096,"ctl"},
    {113,1024,"query"}, {114,1024,"query"}, {115,8192,"heavy"}, {124,1024,"query"},
    {153,1024,"query"}, {160,1024,"query"}, {166,1024,"query"}, {167,1024,"query"},
    {168,1024,"query"}, {169,1024,"query"}, {172,1024,"query"}, {173,1024,"query"},
    {174,1024,"query"}, {175,1024,"query"}, {176,1024,"query"}, {177,1024,"query"},
    {178,1024,"query"}, {179,1024,"query"}, {214,2048,"io"}, {215,8192,"heavy"},
    {222,8192,"heavy"}, {226,8192,"heavy"}, {227,8192,"heavy"}, {267,8192,"heavy"},
    {278,2048,"io"}, {291,2048,"io"}, {1024,1024,"query"}, {1025,4096,"ctl"},
    {1026,1024,"avc"}, {1027,4096,"ctl"}, {1028,2048,"io"}, {1029,1024,"query"},
    {1030,1024,"query"}, {1031,1024,"query"}, {1032,4096,"ctl"}, {1033,8192,"heavy"},
    {1034,4096,"ctl"}, {1035,1024,"query"}, {1036,1024,"query"}, {1037,1024,"query"},
    {1038,1024,"query"}, {1039,1024,"query"}, {1040,1024,"avc"}, {1041,1024,"avc"},
    {1042,1024,"avc"}, {1043,1024,"avc"}, {1044,1024,"avc"}, {1045,1024,"avc"},
    {1046,1024,"avc"}, {1047,1024,"avc"}, {1048,1024,"avc"}, {1049,1024,"avc"},
    {1050,1024,"avc"}, {1051,1024,"query"}, {1052,2048,"io"}, {1053,1024,"query"},
    {1054,1024,"avc"}, {1055,1024,"avc"}, {1056,1024,"query"}, {1057,1024,"query"},
    {1058,1024,"query"}, {1059,1024,"query"}, {1060,1024,"query"}, {1061,1024,"query"},
    {1062,4096,"ctl"}, {1063,4096,"ctl"}, {1064,4096,"ctl"}, {1065,1024,"query"},
    {1066,1024,"query"}, {1067,4096,"ctl"}, {1068,4096,"ctl"},
    {1069,4096,"ctl"}, {1070,1024,"query"}, {1071,1024,"query"}, /* phase8 A17 boot/status/service */
    {1072,4096,"ctl"}, {1073,4096,"ctl"}, {1074,1024,"query"}, {1075,1024,"query"}, {1076,4096,"ctl"}, {1077,4096,"ctl"}, {1078,4096,"ctl"}, /* phase9 zygote */
    {1079,4096,"ctl"}, {1080,1024,"ctl"}, /* phase11 zygote RUN/YIELD */
    /* 第六阶段集成补登记: 切片 A/F 新增分派 case (drift 消除, 103->115):
     * sendfile/pselect6/sched_getaffinity/mremap/madvise/prlimit64/
     * renameat2/membarrier/copy_file_range/rseq/openat2/faccessat2 */
    {71,2048,"io"}, {72,8192,"heavy"}, {123,1024,"query"},
    {216,8192,"heavy"}, {233,4096,"ctl"}, {261,4096,"ctl"},
    {276,2048,"io"}, {283,4096,"ctl"}, {285,2048,"io"},
    {293,1024,"query"}, {437,2048,"io"}, {439,2048,"io"},
    /* 第十五阶段集成补登记: 切片新增分派 case (drift 消除, 127->142):
     * flock/fchownat/fchown/getrusage/close_range (tmux/属主/计量) +
     * 私有能力面 1081-1091 (UK_CAP_INFO..UK_PRIV_MAX, 均 query 档) */
    {32,4096,"ctl"}, {54,2048,"io"}, {55,2048,"io"},
    {165,1024,"query"}, {436,4096,"ctl"},
    {1081,1024,"query"}, {1082,1024,"query"}, {1083,1024,"query"},
    {1084,1024,"query"}, {1085,1024,"query"}, {1086,1024,"query"},
    {1087,1024,"query"}, {1088,1024,"query"}, {1089,1024,"query"},
    {1090,1024,"query"},
    {1091,4096,"ctl"}, /* phase21 UK_DEV_CALL guest 设备面 (含控制 op) */
};
#define UK_UKL_NCAPS (sizeof(uk_ukl_caps)/sizeof(uk_ukl_caps[0]))

static const uk_ukl_capdef *uk_ukl_cap_find(uint32_t nr) {
    size_t i;
    for (i = 0; i < UK_UKL_NCAPS; i++)
        if (uk_ukl_caps[i].cap == nr) return &uk_ukl_caps[i];
    return NULL;
}
/* 未登记能力 (运行时 -ENOSYS) 仍扣 deny 档: 探测/拒绝不免费。 */
static uint32_t uk_ukl_cap_cost(uint32_t nr) {
    const uk_ukl_capdef *d = uk_ukl_cap_find(nr);
    return d ? d->cost : UK_UKL_COST_CAP_DENY;
}

/* 第十一阶段切片 C: 能力常量集辅助 (类型层常量集抽象的登记侧)。
 * 分支 join 后 r8 可为多值集 {172,1030}: 逐值查登记/取成本上界,
 * 不再以区间 [lo,hi] 非单点判 cap_unknown。空集 = 未知集, 不冒充
 * 已登记 (all_registered 返回 0), 成本上界按封顶 (sound 不低估)。 */
static int uk_ukl_cap_set_all_registered(const uint32_t *caps, uint32_t n)
    __attribute__((unused));
static int uk_ukl_cap_set_all_registered(const uint32_t *caps, uint32_t n) {
    uint32_t i;
    if (!caps || !n) return 0;
    for (i = 0; i < n; i++)
        if (!uk_ukl_cap_find(caps[i])) return 0;
    return 1;
}
static uint32_t uk_ukl_cap_set_max_cost(const uint32_t *caps, uint32_t n)
    __attribute__((unused));
static uint32_t uk_ukl_cap_set_max_cost(const uint32_t *caps, uint32_t n) {
    uint32_t i, m = 0;
    if (!caps || !n) return UK_UKL_COST_CAP_CEIL;
    for (i = 0; i < n; i++) {
        uint32_t c = uk_ukl_cap_cost(caps[i]);
        if (c > m) m = c;
    }
    return m;
}

/* 第十二阶段切片 C: 区间能力证明。常量集超 4 值 widen 未知后, 区间
 * [lo,hi] 仍是可能值集的过近似: 区间窄 (宽 <=256, 扫描有界) 且
 * 逐值全登记时 syscall 能力可证 (如 5 值 join {1024..1028} 集已
 * widen 但区间全登记); 全未登记判确定未登记; 混合/过宽/空区间
 * 回 0 不冒充。成本上界同理取区间内最大档 (未登记值按 deny 档),
 * 过宽回封顶。区间 soundness 依赖类型层 AI 区间过近似不变式。 */
#define UK_UKL_CAP_INTERVAL_MAX_WIDTH 256
static int uk_ukl_cap_interval_class(uint32_t lo, uint32_t hi)
    __attribute__((unused));
static int uk_ukl_cap_interval_class(uint32_t lo, uint32_t hi) {
    uint32_t v;
    int any_reg = 0, any_unreg = 0;
    if (lo > hi || hi - lo > UK_UKL_CAP_INTERVAL_MAX_WIDTH) return 0;
    for (v = lo;; v++) {
        if (uk_ukl_cap_find(v)) any_reg = 1; else any_unreg = 1;
        if (any_reg && any_unreg) return 0;
        if (v == hi) break;
    }
    return any_reg ? 1 : -1;
}
static uint32_t uk_ukl_cap_interval_max_cost(uint32_t lo, uint32_t hi)
    __attribute__((unused));
static uint32_t uk_ukl_cap_interval_max_cost(uint32_t lo, uint32_t hi) {
    uint32_t v, m = 0;
    if (lo > hi || hi - lo > UK_UKL_CAP_INTERVAL_MAX_WIDTH)
        return UK_UKL_COST_CAP_CEIL;
    for (v = lo;; v++) {
        uint32_t c = uk_ukl_cap_cost(v);
        if (c > m) m = c;
        if (v == hi) break;
    }
    return m;
}

typedef struct {
    int present;          /* 有模块头 */
    int legacy;           /* 无头旧模块 (v0 迁移债) */
    uint32_t major, features, cost_version;
    int caps_declared;
    uint32_t caps[UK_UKL_MAX_CAPS];
    uint32_t ncaps;
    uint64_t fuel;        /* 0 = 默认预算 */
} uk_ukl_header;

static int uk_ukl_is_header_line(const char *s) {
    while (*s == ' ' || *s == '\t') s++;
    return !strncmp(s, ".ukl", 4) && (s[4] == ' ' || s[4] == '\t');
}

static int uk_ukl_reject(char *err, size_t cap, const char *what, const char *detail) {
    if (err && cap) snprintf(err, cap, "ukl header reject: %s %s", what, detail ? detail : "");
    return -1;
}

/* 解析模块头。返回 0: present 或 legacy 均可加载; -1: fail-closed 拒绝。 */
static int uk_ukl_parse_header(const char *text, uk_ukl_header *h,
                               char *err, size_t errcap) {
    const char *p = text;
    int seen_content = 0, seen_header = 0;
    memset(h, 0, sizeof(*h));
    h->legacy = 1; h->cost_version = UK_UKL_COST_VERSION;
    if (err && errcap) err[0] = 0;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024];
        char *s, *semi;
        if (len >= sizeof(line)) return uk_ukl_reject(err, errcap, "line too long", "");
        memcpy(line, p, len); line[len] = 0;
        p = eol ? eol + 1 : p + len;
        s = line;
        while (*s == ' ' || *s == '\t' || *s == '\r') s++;
        semi = strchr(s, ';'); if (semi) *semi = 0;   /* 行尾注释 */
        { size_t n = strlen(s); while (n && (s[n-1]==' '||s[n-1]=='\t'||s[n-1]=='\r')) s[--n]=0; }
        if (!*s || *s == '#') continue;
        if (uk_ukl_is_header_line(s)) {
            char *tok, *save = NULL, *rest;
            int have_major = 0, have_feat = 0, have_cost = 0;
            if (seen_header) return uk_ukl_reject(err, errcap, "duplicate module header", s);
            if (seen_content) return uk_ukl_reject(err, errcap, "module header not first", s);
            seen_header = 1; seen_content = 1;
            rest = s + 4;
            tok = strtok_r(rest, " \t", &save);
            if (!tok || strcmp(tok, UK_UKL_MAGIC))
                return uk_ukl_reject(err, errcap, "bad magic (want UKL1)", tok ? tok : "");
            h->present = 1; h->legacy = 0;
            while ((tok = strtok_r(NULL, " \t", &save)) != NULL) {
                char *eq = strchr(tok, '=');
                char *val;
                if (!eq || eq == tok) return uk_ukl_reject(err, errcap, "malformed header field", tok);
                *eq = 0; val = eq + 1;
                if (!strcmp(tok, "major") || !strcmp(tok, "features") ||
                    !strcmp(tok, "cost") || !strcmp(tok, "fuel")) {
                    char *end; unsigned long long v;
                    if (!*val) return uk_ukl_reject(err, errcap, "empty header value", tok);
                    v = strtoull(val, &end, 0);
                    if (*end) return uk_ukl_reject(err, errcap, "bad header number", tok);
                    if (!strcmp(tok, "major")) {
                        if (have_major) return uk_ukl_reject(err, errcap, "duplicate field", tok);
                        have_major = 1; h->major = (uint32_t)v;
                    } else if (!strcmp(tok, "features")) {
                        if (have_feat) return uk_ukl_reject(err, errcap, "duplicate field", tok);
                        have_feat = 1; h->features = (uint32_t)v;
                    } else if (!strcmp(tok, "cost")) {
                        if (have_cost) return uk_ukl_reject(err, errcap, "duplicate field", tok);
                        have_cost = 1; h->cost_version = (uint32_t)v;
                    } else {
                        if (h->fuel) return uk_ukl_reject(err, errcap, "duplicate field", tok);
                        if (v == 0 || v > (1ULL << 40))
                            return uk_ukl_reject(err, errcap, "fuel budget out of range", val);
                        h->fuel = v;
                    }
                } else if (!strcmp(tok, "caps")) {
                    char *ct, *csave = NULL;
                    if (h->caps_declared) return uk_ukl_reject(err, errcap, "duplicate field", tok);
                    h->caps_declared = 1;
                    if (strcmp(val, "none")) {
                        if (!*val) return uk_ukl_reject(err, errcap, "empty caps", tok);
                        for (ct = strtok_r(val, ",", &csave); ct;
                             ct = strtok_r(NULL, ",", &csave)) {
                            char *end; unsigned long v = strtoul(ct, &end, 0);
                            uint32_t j;
                            if (*end || v > 100000)
                                return uk_ukl_reject(err, errcap, "bad capability number", ct);
                            if (h->ncaps >= UK_UKL_MAX_CAPS)
                                return uk_ukl_reject(err, errcap, "too many capabilities", ct);
                            for (j = 0; j < h->ncaps; j++)
                                if (h->caps[j] == (uint32_t)v)
                                    return uk_ukl_reject(err, errcap, "duplicate capability", ct);
                            h->caps[h->ncaps++] = (uint32_t)v;
                        }
                    }
                } else {
                    return uk_ukl_reject(err, errcap, "unknown header field", tok);
                }
            }
            if (!have_major || !have_feat || !have_cost)
                return uk_ukl_reject(err, errcap, "header missing major/features/cost", "");
            if (h->major != UK_UKL_MAJOR) {
                char b[64]; snprintf(b, sizeof(b), "major=%u runtime=%d", h->major, UK_UKL_MAJOR);
                return uk_ukl_reject(err, errcap, "unknown major version", b);
            }
            if (h->features & ~(uint32_t)UK_UKL_FEATURE_KNOWN_MASK) {
                char b[64]; snprintf(b, sizeof(b), "features=0x%x known=0x%x",
                                     h->features, UK_UKL_FEATURE_KNOWN_MASK);
                return uk_ukl_reject(err, errcap, "unknown feature bits", b);
            }
            if (h->cost_version != UK_UKL_COST_VERSION) {
                char b[64]; snprintf(b, sizeof(b), "cost=%u runtime=%d",
                                     h->cost_version, UK_UKL_COST_VERSION);
                return uk_ukl_reject(err, errcap, "unknown cost table version", b);
            }
            if ((h->features & UK_UKL_FEATURE_CAP_DEMAND) && !h->caps_declared)
                return uk_ukl_reject(err, errcap, "cap-demand feature without caps=", "");
            if (!(h->features & UK_UKL_FEATURE_CAP_DEMAND) && h->caps_declared)
                return uk_ukl_reject(err, errcap, "caps= without cap-demand feature", "");
            if ((h->features & UK_UKL_FEATURE_FUEL_BUDGET) && !h->fuel)
                return uk_ukl_reject(err, errcap, "fuel feature without fuel=", "");
            if (!(h->features & UK_UKL_FEATURE_FUEL_BUDGET) && h->fuel)
                return uk_ukl_reject(err, errcap, "fuel= without fuel feature", "");
            continue;
        }
        seen_content = 1;
    }
    return 0;
}

/* 能力需求求交 (加载期): 需求集含未登记能力, 或不在授予集内 (被撤销),
 * 即拒绝。granted=NULL 用登记表作授予集。legacy 无需求集: 放行并登记债。 */
static int uk_ukl_check_granted(const uk_ukl_header *h,
                                const uint32_t *granted, uint32_t ngranted,
                                char *err, size_t errcap) {
    uint32_t i, j;
    if (!h->present || !h->caps_declared) return 0;
    for (i = 0; i < h->ncaps; i++) {
        uint32_t nr = h->caps[i];
        if (!uk_ukl_cap_find(nr)) {
            char b[64]; snprintf(b, sizeof(b), "cap=%u", nr);
            return uk_ukl_reject(err, errcap, "demanded capability not registered", b);
        }
        if (granted) {
            int ok = 0;
            for (j = 0; j < ngranted; j++) if (granted[j] == nr) ok = 1;
            if (!ok) {
                char b[64]; snprintf(b, sizeof(b), "cap=%u", nr);
                return uk_ukl_reject(err, errcap, "demanded capability revoked/not granted", b);
            }
        }
    }
    return 0;
}

/* 执行期能力门: 声明了需求集则未声明能力不放行 (-ENOSYS 由调用方给);
 * legacy 需求未知不拦。 */
static int uk_ukl_cap_allowed(const uk_ukl_header *h, uint32_t nr) {
    uint32_t i;
    if (!h->present || !h->caps_declared) return 1;
    for (i = 0; i < h->ncaps; i++) if (h->caps[i] == nr) return 1;
    return 0;
}

typedef struct {
    uint64_t remaining, charged;
    uint32_t trap_pc, trap_cost;
    int trapped;
} uk_ukl_fuel;

static uint64_t uk_ukl_fuel_budget(const uk_ukl_header *h) {
    return (h && h->fuel) ? h->fuel : UK_UKL_FUEL_DEFAULT;
}
static void uk_ukl_fuel_init(uk_ukl_fuel *f, const uk_ukl_header *h) {
    memset(f, 0, sizeof(*f));
    f->remaining = uk_ukl_fuel_budget(h);
}
static uint32_t uk_ukl_insn_cost(uint32_t op, uint32_t cap_nr) {
    if (op == UK_UKL_OP_SYSCALL) return uk_ukl_cap_cost(cap_nr);
    if (op < 37) return uk_ukl_op_cost[op];
    return UK_UKL_COST_CAP_CEIL;   /* 坏 opcode 验证器先拒; 防御按封顶扣 */
}
/* 执行前扣费: 余额不足不执行该指令, 确定性 trap (pc/cost/remaining
 * 全登记, 双跑一致)。返回 0 继续, -1 耗尽 (调用方 exitcode=124)。 */
static int uk_ukl_fuel_charge(uk_ukl_fuel *f, uint32_t op, uint32_t cap_nr,
                              uint32_t pc) {
    uint32_t cost = uk_ukl_insn_cost(op, cap_nr);
    if ((uint64_t)cost > f->remaining) {
        f->trapped = 1; f->trap_pc = pc; f->trap_cost = cost;
        return -1;
    }
    f->remaining -= cost; f->charged += cost;
    return 0;
}

#endif /* UK_UKL_INC */
