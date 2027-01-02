/* 由 cbindgen 从 rust/src/lib.rs 生成; 请勿手改。 */

#ifndef UKERNEL_RUST_POC_H
#define UKERNEL_RUST_POC_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#define UK_MEM 65536

#define UK_JNI_OUTMAX 65536

/**
 * 与 C `UK_JNI_TRACE_MAX` 一致的 trace 回读上限。
 */
#define UK_JNI_TRACE_MAX (256 * 1024)

#define FLAG_RBAC 32

#define FLAG_REGISTRY 64

#define FLAG_NETCON 128

typedef struct UkRsLineOut {
    int rc;
    char err[256];
    char mn[64];
    char rest[1024];
    int has_instr;
    uint32_t pad;
    uint32_t nlabels;
    char label_names[8][80];
    uint32_t label_addrs[8];
    uint32_t nconsts;
    char const_names[8][96];
    uint64_t const_vals[8];
    uint32_t nsetconst;
    char setconst_names[8][80];
    uint64_t setconst_vals[8];
    uint32_t nbytes;
    uint8_t bytes[2048];
} UkRsLineOut;

typedef struct UkRsPrepOut {
    int n;
    int pre;
    int post;
    char tok[12][2048];
} UkRsPrepOut;

typedef struct UkRsMnemOut {
    int rc;
    int idx;
    uint32_t a0;
    uint32_t a1;
    uint32_t plen;
    uint32_t acq;
    uint32_t rel;
    uint32_t sz;
    int fixed;
    int suffix_ok;
    char err[256];
} UkRsMnemOut;

/**
 * C ABI: 后缀解析 (a64_suffix 的 Rust 等价)。
 * # Safety
 * s 为 NUL 结尾 C 字符串; out 指向单个 UkRsSuffixOut。
 */
typedef struct UkRsSuffixOut {
    int ok;
    uint32_t acq;
    uint32_t rel;
    uint32_t sz;
    int fixed;
} UkRsSuffixOut;

typedef struct UkRsInstrOut {
    int rc;
    uint32_t nwords;
    uint32_t words[16];
    char err[256];
} UkRsInstrOut;

/**
 * C 侧提供的回调与状态读指针。
 */
typedef struct UkRsAsmLoopCfg {
    void *ctx;
    void (*pass_cb)(void*, int, uint32_t);
    int (*line_cb)(void*, const char*);
    const uint32_t *pos;
    const char *err;
    uintptr_t err_cap;
    const int *need_relax;
    const int *layout_converged;
} UkRsAsmLoopCfg;

typedef struct UkRsAsmLoopOut {
    int rc;
    uint32_t size;
    char err[256];
} UkRsAsmLoopOut;

/**
 * 与 C `typedef struct { char *p; size_t n, cap; } jbuf` 逐字段同布局。
 */
typedef struct UkRsJbuf {
    char *p;
    uintptr_t n;
    uintptr_t cap;
} UkRsJbuf;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * PoC 版本戳, 供 C 侧确认链接的是本 crate。
 */
uint32_t uk_rust_poc_version(void);

/**
 * C ABI: `uint32_t uk_rust_poc_crc32(uint32_t acc, const uint8_t *data, size_t n);`
 * 返回 `acc` 初始值的 CRC32 (ISO-HDLC / zlib 多项式, 反射输入, 无最终取反)。
 * `data` 为 NULL 且 `n > 0` 时返回 `u32::MAX` 作为错误码。
 *
 * # Safety
 * `data` 必须指向至少 `n` 字节的有效可读内存, 或当 `n == 0` 时可为 NULL。
 */
uint32_t uk_rust_poc_crc32(uint32_t acc, const uint8_t *data, uintptr_t n);

/**
 * C ABI: 汇编 .ukl 文本。返回 opaque handle, 失败返回 NULL 并把错误写 err
 * (错误文本与 C 的 uk_assemble 逐字一致)。
 *
 * # Safety
 * text 必须是 NUL 结尾 C 字符串; err 指向至少 cap 字节可写内存。
 */
void *uk_rs_assemble(const char *text, char *err, uintptr_t cap);

/**
 * # Safety
 * h 必须来自 uk_rs_assemble 且未 close。
 */
void uk_rs_asm_close(void *h);

uint32_t uk_rs_asm_ncode(void *h);

/**
 * 返回 code 数组只读指针 (长度 2*ncode 个 u32), C 侧复制后用。
 */
const uint32_t *uk_rs_asm_code(void *h);

uint32_t uk_rs_asm_memused(void *h);

/**
 * 返回 UK_MEM 字节内存初值只读指针 (仅前 memused 有效, 其余为零)。
 */
const uint8_t *uk_rs_asm_mem(void *h);

uint32_t uk_rs_asm_nfiles(void *h);

/**
 * 复制第 i 个 .file 条目的 path/ctx/content 到 C 的固定数组 (逐字段 NUL 结尾)。
 * # Safety
 * h 为存活 handle; 三个 out 指针各自指向声明的容量字节可写内存。
 */
int uk_rs_asm_file(void *h,
                   uint32_t i,
                   char *out_path,
                   uintptr_t path_cap,
                   char *out_ctx,
                   uintptr_t ctx_cap,
                   char *out_content,
                   uintptr_t content_cap);

/**
 * C ABI: 统一编码入口。返回 0=成功(out 写编码字), -1=失败(err 写错误文本)。
 *
 * # Safety
 * args 指向 n 个 u64, out/err 可为 NULL 之外的合法可写指针。
 */
int uk_rs_encode(uint32_t kind,
                 const uint64_t *args,
                 uintptr_t n,
                 uint32_t *out,
                 char *err,
                 uintptr_t cap);

/**
 * C ABI 统一解析入口。
 * kind: 0=parse_num 1=parse_reg 2=parse_shift 3=parse_extend 4=cond_code
 *       5=parse_expr 6=rel_off
 * out[0]=返回码 (cond_code 时为返回值本身, 可为 -1), out[1..] 为输出参数。
 * sym_names/sym_vals 为平行数组, 长度 nsym; pass/pos 供 parse_expr/rel_off。
 *
 * # Safety
 * s 为 NUL 结尾 C 字符串; out 指向 nout 个 u64; sym_names 指向 nsym 个
 * NUL 结尾 C 字符串指针; sym_vals 指向 nsym 个 u64; err 指向 cap 字节。
 */
int uk_rs_asm_parse(uint32_t kind,
                    const char *s,
                    uint64_t *out,
                    uintptr_t nout,
                    const char *const *sym_names,
                    const uint64_t *sym_vals,
                    uintptr_t nsym,
                    int32_t pass,
                    uint64_t pos,
                    char *err,
                    uintptr_t cap);

/**
 * C ABI: 行级前端解析。
 * # Safety
 * text 为 NUL 结尾 C 字符串; sym_names 指向 nsym 个 NUL 结尾字符串指针;
 * sym_vals 指向 nsym 个 u64; out 指向单个 UkRsLineOut。
 */
int uk_rs_asm_line(const char *text,
                   uint32_t pos,
                   int32_t pass,
                   const char *const *sym_names,
                   const uint64_t *sym_vals,
                   uintptr_t nsym,
                   struct UkRsLineOut *out);

/**
 * C ABI: 操作数切分。
 * # Safety
 * rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsPrepOut。
 */
int uk_rs_asm_prep(const char *rest, struct UkRsPrepOut *out);

/**
 * 返回: 1=新增 (out_name 已填截断名), 0=已存在且 pass!=1 (无操作),
 * -1=重复定义 (pass==1), -99=参数错误。decode phase153: 符号表
 * 堆动态扩容, 无 512 上限 (旧 -2 溢出面撤销)。
 *
 * # Safety
 * name 为 NUL 结尾 C 字符串; sym_names 指向 nsym 个 NUL 结尾字符串指针
 * (即已截断存储名); out_name 指向 name_cap 字节; err 指向 err_cap 字节。
 */
int uk_rs_sym_add(const char *name,
                  uint32_t _addr,
                  int _is_const,
                  uint64_t _val,
                  const char *const *sym_names,
                  uintptr_t nsym,
                  int pass,
                  char *out_name,
                  uintptr_t name_cap,
                  char *err,
                  uintptr_t err_cap);

/**
 * 返回匹配索引 (0..nsym-1) 或 -1。
 *
 * # Safety
 * name/sym_names 为 NUL 结尾 C 字符串 (后者 nsym 个指针)。
 */
int uk_rs_sym_find(const char *name, const char *const *sym_names, uintptr_t nsym);

/**
 * C ABI: 助记符表查询。
 * kind: 0=logic 1=condsel 2=lse 3=exclusive 4=ldst
 * # Safety
 * mn 为 NUL 结尾 C 字符串; out 指向单个 UkRsMnemOut。
 */
int uk_rs_mnem_table(uint32_t kind, const char *mn, struct UkRsMnemOut *out);

int uk_rs_mnem_suffix(const char *s, uint32_t sz_in, struct UkRsSuffixOut *out);

/**
 * C ABI: 指令分派决策 (第一~二片)。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; sym_names 指向 nsym 个 NUL 结尾字符串
 * 指针, sym_vals 指向 nsym 个 u64 (is_const?val:addr); out 指向单个
 * UkRsInstrOut。
 */
int uk_rs_asm_instr(const char *mn,
                    const char *rest,
                    int pass,
                    uint64_t pos,
                    const char *const *sym_names,
                    const uint64_t *sym_vals,
                    uintptr_t nsym,
                    struct UkRsInstrOut *out);

/**
 * C ABI: 驱动两遍汇编主循环。
 * # Safety
 * text 为 NUL 结尾 C 字符串; cfg 的回调/指针在调用期间必须有效;
 * out 指向单个 UkRsAsmLoopOut。
 */
int uk_rs_asm_loop(const char *text, const struct UkRsAsmLoopCfg *cfg, struct UkRsAsmLoopOut *out);

/**
 * C ABI: SIMD/FP 前置组第一片决策。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix(const char *mn, const char *rest, struct UkRsInstrOut *out);

/**
 * C ABI: SIMD/FP 前置组第二片决策。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix2(const char *mn, const char *rest, struct UkRsInstrOut *out);

/**
 * C ABI: SIMD/FP 前置组第三片决策。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix3(const char *mn, const char *rest, struct UkRsInstrOut *out);

/**
 * C ABI: SIMD/FP 前置组第四片决策。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix4(const char *mn, const char *rest, struct UkRsInstrOut *out);

/**
 * C ABI: SIMD/FP 前置组第五片决策。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix5(const char *mn, const char *rest, struct UkRsInstrOut *out);

/**
 * C ABI: SIMD/FP 前置组第六片决策。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix6(const char *mn, const char *rest, struct UkRsInstrOut *out);

/**
 * C ABI: SIMD/FP 前置组第七片决策。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix7(const char *mn, const char *rest, struct UkRsInstrOut *out);

/**
 * C ABI: SIMD/FP 前置组第八片决策 (额外携带符号表供 parse_expr)。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; nm/vl 指向 nsym 个并行元素; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix8(const char *mn,
                       const char *rest,
                       const char *const *nm,
                       const uint64_t *vl,
                       uint32_t nsym,
                       int32_t pass,
                       struct UkRsInstrOut *out);

/**
 * C ABI: SIMD/FP 前置组第九片决策。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix9(const char *mn, const char *rest, struct UkRsInstrOut *out);

/**
 * C ABI: SIMD/FP 前置组第十片决策 (额外携带符号表供 fccmp 的 parse_expr)。
 * # Safety
 * mn/rest 为 NUL 结尾 C 字符串; nm/vl 指向 nsym 个并行元素; out 指向单个 UkRsInstrOut。
 */
int uk_rs_asm_vprefix10(const char *mn,
                        const char *rest,
                        const char *const *nm,
                        const uint64_t *vl,
                        uint32_t nsym,
                        int32_t pass,
                        struct UkRsInstrOut *out);

/**
 * C ABI: 布局填充计算。返回 0 成功 / 负错误码; out 为 NULL 回 -1。
 *
 * # Safety
 * `out_padded` 须为可写 u64 指针或 NULL。
 */
int32_t uk_rust_mem_layout(uint64_t size, uint64_t align, uint64_t *out_padded);

/**
 * C ABI: 预算口径 (min, max) 打包回报, 供 C 侧对账。
 */
int32_t uk_rust_mem_budget_bounds(uint64_t *out_min, uint64_t *out_max);

/**
 * phase2 C ABI: size class 计算。返回 0 成功 / -1 NULL / -3 溢出。
 *
 * # Safety
 * `out_class` 须为可写 u64 指针或 NULL。
 */
int32_t uk_rust_mem_size_class(uint64_t size, uint64_t *out_class);

/**
 * phase5 C ABI: memsz 提交档。0 成功 / -1 NULL / -3 超上限。
 *
 * # Safety
 * `out_committed` 须为可写 u64 指针或 NULL。
 */
int32_t uk_rust_mem_memsz_committed(uint64_t need, uint64_t *out_committed);

/**
 * phase5 C ABI: memsz 对账漂移/界内打包回报。0 成功 / -1 NULL。
 *
 * # Safety
 * `out_drift`/`out_in_bounds` 须为可写指针或 NULL。
 */
int32_t uk_rust_mem_memsz_reconcile(uint64_t committed,
                                    uint64_t observed,
                                    int64_t *out_drift,
                                    uint64_t *out_in_bounds);

/**
 * phase5 C ABI: 冲突明细一字打包。0 成功 / -1 NULL。
 *
 * # Safety
 * `out_packed` 须为可写 u64 指针或 NULL。
 */
int32_t uk_rust_mem_conflict_pack(uint64_t shared,
                                  uint64_t mut_present,
                                  uint64_t checkouts,
                                  uint64_t reservations,
                                  uint64_t scope_depth,
                                  uint64_t *out_packed);

/**
 * phase6 C ABI: memsz 需求/观测对账。0 成功 / -1 NULL / -3 超上限。
 *
 * # Safety
 * 三个 out 指针须为可写指针或 NULL。
 */
int32_t uk_rust_mem_memsz_observe(uint64_t need,
                                  uint64_t observed,
                                  uint64_t *out_expected,
                                  int64_t *out_drift,
                                  uint64_t *out_in_bounds);

/**
 * phase6 C ABI: 冲突打包解包, 六字段依次写入 out_fields[0..6]
 * (shared/mut/checkouts/reservations/scope_depth/exclusive_ready)。
 * 0 成功 / -1 NULL / -2 保留位非零。
 *
 * # Safety
 * `out_fields` 须指向至少 6 个可写 u64 或为 NULL。
 */
int32_t uk_rust_mem_conflict_unpack(uint64_t packed, uint64_t *out_fields);

/**
 * phase7 C ABI: memsz 漂移告警分级。0 成功 / -1 NULL /
 * -2 坏阈值 / -3 超上限。
 *
 * # Safety
 * 两个 out 指针须为可写指针或 NULL。
 */
int32_t uk_rust_mem_memsz_alarm(uint64_t need,
                                uint64_t observed,
                                uint64_t warn_permille,
                                uint64_t *out_level,
                                uint64_t *out_permille);

/**
 * phase8 C ABI: memsz 告警去抖判定。0 成功 / -1 NULL /
 * -2 坏阈值 (confirm=0 或 level>2)。
 *
 * # Safety
 * 三个 out 指针须为可写指针或 NULL。
 */
int32_t uk_rust_mem_memsz_debounce(uint64_t level,
                                   uint64_t streak_before,
                                   uint64_t confirm,
                                   uint64_t *out_streak,
                                   uint64_t *out_confirmed,
                                   uint64_t *out_suppressed);

extern void *realloc(void *p, uintptr_t size);

extern void free(void *p);

/**
 * # Safety: b 指向单个 UkRsJbuf; extra 为需要追加的字节数。
 */
int uk_rs_jb_need(struct UkRsJbuf *b, uintptr_t extra);

/**
 * # Safety: b 指向单个 UkRsJbuf; s 指向至少 n 字节 (或为 NULL)。
 */
int uk_rs_jb_put(struct UkRsJbuf *b, const char *s, uintptr_t n);

/**
 * # Safety: b 指向单个 UkRsJbuf; s 为 NUL 结尾 C 字符串 (或 NULL)。
 */
int uk_rs_jb_puts(struct UkRsJbuf *b, const char *s);

/**
 * # Safety: b 指向单个 UkRsJbuf; s 指向至少 n 字节 (或为 NULL)。
 */
int uk_rs_jb_json(struct UkRsJbuf *b, const char *s, uintptr_t n);

/**
 * # Safety: b/key/s 均为合法指针, s 指向至少 n 字节 (s 可为 NULL)。
 */
int uk_rs_jb_str(struct UkRsJbuf *b, const char *key, const char *s, uintptr_t n, int comma);

/**
 * # Safety: b/key/s 均为合法指针 (s 可为 NULL)。
 */
int uk_rs_jb_cstr(struct UkRsJbuf *b, const char *key, const char *s, int comma);

/**
 * # Safety: b/key 为合法指针。
 */
int uk_rs_jb_bool(struct UkRsJbuf *b, const char *key, int v, int comma);

/**
 * # Safety: b/key 为合法指针。
 */
int uk_rs_jb_num(struct UkRsJbuf *b, const char *key, uint64_t v, int comma);

/**
 * # Safety: b 指向单个 UkRsJbuf; msg 为 NUL 结尾 C 字符串 (或 NULL)。
 */
int uk_rs_jb_err_body(struct UkRsJbuf *b, const char *msg);

/**
 * # Safety: b 指向单个 UkRsJbuf; 释放 p 并把三个字段清零 (复刻 C 的 free+memset)。
 */
int uk_rs_jb_free(struct UkRsJbuf *b);

/**
 * C 函数指针签名: `void (*)(void *opaque, int fd, const char *s, size_t n)`。
 * # Safety
 * s 指向至少 n 字节; 由 C 的 uk_set_output_sink 回调调用。
 */
void uk_rs_jni_sink(void *opaque, int fd, const char *s, uintptr_t n);

/**
 * 复刻 C `free(g_out.p); memset(&g_out,0,sizeof(g_out))`。
 */
int uk_rs_jni_capture_begin(void);

/**
 * 供 C 的 `jni_run_tail` 读取捕获内容 (在混合下替代 `g_out.p/n/cap`)。
 */
const char *uk_rs_jni_out(void);

uintptr_t uk_rs_jni_out_len(void);

uintptr_t uk_rs_jni_out_cap(void);

/**
 * 复刻 C `jb_read_file`: rewind 后按 1024 字节块 fread 追加到 b。
 * # Safety
 * b 指向单个 UkRsJbuf; f 为合法 FILE* (可为 NULL, 此时直接返回)。
 */
int uk_rs_jb_read_file(struct UkRsJbuf *b, void *f);

/**
 * 复刻 C `jni_run_tail` 的字段序列。
 *
 * - `output`/`trace` 用**显式长度** (可含内嵌 NUL, 由 JSON 转义处理);
 * - `err` 是 NUL 结尾 C 字符串 (用 strlen 语义, 可为 NULL);
 * - `exitcode` 按有符号十进制输出 (-1 就是 -1, 与 C 裁判一致)。
 *
 * # Safety
 * `o` 指向单个 `UkRsJbuf`; `output` 指向至少 `output_len` 字节,
 * `trace` (当 has_trace!=0) 指向至少 `trace_len` 字节; `err` 为合法
 * NUL 结尾字符串或 NULL。
 */
int uk_rs_jni_run_tail(struct UkRsJbuf *o,
                       const char *output,
                       uintptr_t output_len,
                       const char *trace,
                       uintptr_t trace_len,
                       int has_trace,
                       uint64_t steps,
                       int exitcode,
                       const char *err);

/**
 * C ABI: 校验一个 UKP v1 文件。返回 0=通过, 1=解析/引用错误, 2=参数错误。
 * out 写 OK 行或 `ERROR ...` 首条, cap 为缓冲区大小。
 *
 * # Safety
 * path 必须是非 NULL 的 NUL 结尾 C 字符串; out 必须指向至少 cap 字节可写内存。
 */
int uk_rs_ukp_check(const char *path,
                    char *out,
                    uintptr_t cap);

/**
 * C ABI: 返回 Rust UKP 模块版本戳 (阶段 3 第三步 = 28)。
 */
uint32_t uk_rs_ukp_version(void);

/**
 * 把 Rust `Policy` 封成 opaque handle 交给 C 保管。所有权归 C:
 * 必须且只能由 `uk_rs_ukp_close` 释放一次。
 */
void *uk_rs_ukp_open(const char *path);

/**
 * # Safety
 * h 必须来自 `uk_rs_ukp_open` 且未被 close。
 */
void uk_rs_ukp_close(void *h);

/**
 * C ABI: AVC 决策。返回 1=允许 0=拒绝 -1=参数/handle 错误;
 * allowed / dont / auditallow 可为 NULL, 非 NULL 时带回逐位状态。
 *
 * # Safety
 * h 必须是 open 产生且未 close 的 handle; 三个 out 指针要么 NULL 要么可写。
 */
int uk_rs_avc(void *h,
              uint32_t st,
              uint32_t tt,
              uint32_t cls,
              uint64_t req,
              uint64_t *allowed,
              uint64_t *dont,
              int *auditallow);

/**
 * C ABI: 同步条件表达式的布尔值 (C 侧 SETBOOL 会动态改策略状态,
 * opaque handle 必须与 C 的 bool_val 保持一致, 否则条件规则决策会漂移)。
 * 返回 0=成功 -1=参数/handle 错误。
 *
 * # Safety
 * h 必须是 open 产生且未 close 的 handle; C 侧保证单线程、调用期间无并发 FFI。
 */
int uk_rs_setbool(void *h,
                  uint32_t bid,
                  uint8_t val);

/**
 * C ABI: neverallow 静态校验。返回 0=通过 1=违规(msg 写入 out) -1=参数错。
 *
 * # Safety
 * h 必须是 open 产生且未 close 的 handle; out 必须指向至少 cap 字节可写内存。
 */
int uk_rs_neverallow(void *h, char *out, uintptr_t cap);

int32_t uk_rs_lookup(void *h, uint32_t kind, const char *name);

const char *uk_rs_ctx_name(void *h, uint32_t id);

const char *uk_rs_class_name(void *h, uint32_t id);

const char *uk_rs_ctx_of_type(void *h, uint32_t t);

uint32_t uk_rs_ctx_type(void *h, uint32_t id);

/**
 * # Safety
 * out 必须指向至少 cap 字节可写内存; h 为存活 handle。
 */
int uk_rs_perms_to_str(void *h, uint64_t mask, char *out, uintptr_t cap);

/**
 * # Safety
 * names 指向 n 个 NUL 结尾 C 字符串指针; h 为存活 handle。
 */
uint64_t uk_rs_class_permmask(void *h, uint32_t cls, const char *const *names, uintptr_t n);

int32_t uk_rs_label_for_path(void *h, const char *path);

int32_t uk_rs_prop_context_for(void *h, const char *name);

int32_t uk_rs_prop_check_type(void *h, const char *name, const char *v);

int32_t uk_rs_ks2_context_for(void *h, uint32_t ns);

/**
 * # Safety
 * h 为存活 handle; err 可为 NULL。返回指针存活到 close (或静态串), 失败返回 NULL。
 */
const char *uk_rs_ks2_target_context(void *h,
                                     uint32_t dom,
                                     uint32_t uid,
                                     uint32_t ns,
                                     int *err);

int32_t uk_rs_nametrans_type(void *h, uint32_t st, uint32_t tt, uint32_t cls, const char *name);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* UKERNEL_RUST_POC_H */
