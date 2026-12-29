# upstream/POLICYDB.md — libsepol kernel policydb 二进制格式

`tools/policydb.py` 实现的格式依据、字段顺序与**诚实边界**。检索日期 2026-12-18。

## 为什么需要它

前面几轮一直声明的最大限制是：「UKP v1 不是 `/sys/fs/selinux/policy` 的 libsepol 原始二进制，
要吃真机策略需补格式转换器」。本轮把这条从「下一步」推进到「有实现、有明确边界」：

```
/sys/fs/selinux/policy 或 precompiled_sepolicy
        │ sepolicy_probe.py   (头部严格探测 + 画像对照)
        ▼
   policydb 结构化摘要 / JSON
        │ import_sepolicy.py  (已交叉验证的主体解析 → CIL)
        ▼
   CIL ── ukp_pack.py ──> UKP v1 ── ukp_dump.py ──> CIL (闭环)
        │
        ▼
   ukernel --policy imported.ukp <program.ukl|.s>
```

## 头部（严格可信，可直接用于真机探测）

来自 `security/selinux/ss/policydb.c` 的 `policydb_read()` 开头与
`libsepol/src/policydb.c` 的 `policydb_read()`：

| 顺序 | 字段 | 说明 |
|---|---|---|
| 1 | `u32 magic` | `POLICYDB_MAGIC = 0xF97CFF8C`；`0xF97CFF8D` 是 module policy，明确区分 |
| 2 | `u32 len` + 字节串 | `POLICYDB_STRING = "SE Linux"`（8 字节，不含 NUL） |
| 3 | `u32[4]` | `policyvers`, `config`, `sym_num`, `ocon_num` |
| 4 | `ebitmap policycaps` | 仅 `policyvers >= POLICYDB_VERSION_POLCAP(22)` |
| 5 | `ebitmap permissive_map` | 仅 `policyvers >= POLICYDB_VERSION_PERMISSIVE(23)` |

`config` 位：`POLICYDB_CONFIG_MLS=1`、`REJECT_UNKNOWN=2`、`ALLOW_UNKNOWN=4`。
`ebitmap`（`libsepol/src/ebitmap.c` 的 `ebitmap_read`）：`u32[3] {mapsize=64, highbit, count}`，
后接 `count` 个 `{u32 startbit, u64 map}` 节点。

本工程夹具 `build/sepolicy_fixture.bin` 的前 32 字节（与官方格式逐字对应）：

```
8c ff 7c f9 08 00 00 00 53 45 20 4c 69 6e 75 78
1e 00 00 00 00 00 00 00 08 00 00 00 07 00 00 00
```

即 magic=0xf97cff8c、字符串长度 8、"SE Linux"、policyvers=30、config=0(非 MLS)、
sym_num=8、ocon_num=7（v30 按官方 compat 表），随后是 policycaps ebitmap 的 mapsize=64。

`ocon_num` 不是常量：内核/libsepol `policydb_compat[]` 按版本给出
（`<=XPERMS_IOCTL(30)` 为 `OCON_NODE6+1`=7，`>=INFINIBAND(31)` 为
`OCON_IBENDPORT+1`=9）。
解析器一律以头部读到的 `ocon_num` 为准循环，`sepolicy_probe.py` 同时打印
`官方 compat 表期望 N` 便于核对；不一致时记入 `unsupported`。

## 主体（按官方字段顺序的尽力解析）

| 结构 | 字段顺序依据 |
|---|---|
| `symtab_read` | `libsepol/src/policydb.c`：`u32[2]{nprim, nel}` + `nel` 个 `read_f` |
| `common_read` / `class_read` / `perm_read` | 同上 2023-11 补丁 diff 给出的 `buf[4]` / `buf[6]` / `buf[2]` 顺序与 `key`/`comkey` 字符串 |
| `role_read` / `type_read` / `user_read` / `sens_read` / `cat_read` / `cond_read_bool` | 同上 diff；`ebitmap` 位于对应 datum 之后 |
| `avtab_read` / `avtab_read_item` | `libsepol/src/avtab.c` 与 `ss/avtab.h`：`u32 nel`，每个 item 为 `u16[4]{source_type,target_type,target_class,specified}` + `u32 datum`；`AVTAB_XPERMS` 的 datum 换成 `u8 specified + u8 driver + u32[8] perms`（34 字节，`policyvers >= XPERMS_IOCTL(30)`） |
| `avtab_extended_perms` | `ss/avtab.h`：`specified` 取 `IOCTLFUNCTION=1` / `IOCTLDRIVER=2` / `NLMSG=3`；`driver` 为高 8 位，`perms.p[8]` 共 256 位。IOCTLFUNCTION/NLMSG 的位 `i` 对应 `(driver<<8)|i`；**IOCTLDRIVER 的位 `d` 对应整个 driver `d`**（内核 `services_compute_xperms_decision` 用 `security_xperm_test(perms.p, xpermd->driver)`）。`AVTAB_XPERMS_ALLOWED=0x0100` / `AUDITALLOW=0x0200` / `DONTAUDIT=0x0400` |
| 条件扩展权限 | 内核 `avtab_read_item(..., conditional=true)` 与 `policydb_has_cond_xperms_feature()`：`vers < POLICYDB_VERSION_COND_XPERMS(34)` 时 `cond_read_av_list` 里出现 `AVTAB_XPERMS` 必须拒绝；v34 起用与 `te_avtab` **完全相同**的 34 字节 datum 编码 |
| AVTAB 常量 | `AVTAB_ALLOWED=0x0001`、`AUDITALLOW=0x0002`、`AUDITDENY=0x0004`、`TRANSITION=0x0010`、`MEMBER=0x0020`、`CHANGE=0x0040`、`XPERMS_*=0x0100/0200/0400`、`ENABLED=0x8000` |
| `cond_read_list` | `security/selinux/ss/conditional.h` 的 `cond_expr_node` 逆波兰表达式 + true/false avtab 子表 |
| `role_trans` / `role_allow` | `policydb_read` diff：`u32 nel` + `nel` 个 `u32[3]{role,type,new_role}` / `u32[2]{role,new_role}` |
| `filename_trans` | `libsepol` 2021-12 补丁 diff 的 `filename_trans_read_one_compat`：`u32 len` + name + `u32[4]{stype,ttype,tclass,otype}`；`policyvers >= COMP_FTRANS(33)` 用紧凑格式 `u32[3]{ttype,tclass,ndatum}` + `ndatum*(ebitmap stypes, u32 otype)` |
| `filename_compute_type` | 内核 `security/selinux/ss/services.c`：key=`(ttype, tclass, name)`，`datum->stypes` 位 `i` 对应源类型 `i+1`（`ebitmap_get_bit(stype-1)`），命中则 `newcontext.type = datum->otype`。`libsepol kernel_to_cil.c` 把该表还原成 `(typetransition src tgt class "name" otype)`。2023-11 内核提议的 exact/prefix/suffix 优先级与 `PREFIX_SUFFIX=34` 未进入最终主线（v34 最终为 `COND_XPERMS`），本工程只做 exact |
| `ocontext_read` | 内核 2010 commit `692a8a2` 的独立函数：`ocon_num` 组 `u32 nel`，各 case 的 `buf` 数量与 `context_read_and_validate` 次数见下表 |
| `genfs_read` | `u32 nel` + 每项 `(len+fstype, u32 nel2, nel2×(len+name, u32 sclass, context))` |
| `class_read` 高版本字段 | `>=NEW_OBJECT_DEFAULTS(27)` 在 perms 后追加 `u32[3]{default_user,default_role,default_range}`；`>=DEFAULT_TYPE(28)` 再追加 `u32{default_type}` |
| `range_trans` / `type_attr_map` | `policyvers >= MLS(19)` 读一个 `u32 nel`；尾部 `p->p_types.nprim` 个 ebitmap（`policyvers >= AVTAB(20)`） |

`ocontext` 各 case（`OCON_NUM=9`，名称 `isid/fs/port/netif/node/fsuse/node6/ibpkey/ibendport`）：

| case | 字段 | context 数 |
|---|---|---|
| ISID | `u32 sid` | 1 |
| FS / NETIF | `u32 len` + name | 2 |
| PORT | `u32[3]{protocol,low_port,high_port}` | 1 |
| NODE | `u32[2]{addr,mask}` | 1 |
| FSUSE | `u32 behavior` + `u32 len` + name | 1 |
| NODE6 | `u32[8]`（addr[4]+mask[4]） | 1 |
| IBPKEY | `u32[4]`（subnet_prefix u64 + low_pkey + high_pkey） | 1 |
| IBENDPORT | `u32[2]{len,port}` + dev_name | 1 |

非 MLS 的 `context` 就是 `u32[3]{user,role,type}`（`context_read_and_validate` 去掉 MLS range 部分）。

**读取顺序**（官方 `policydb_read`，`POLICY_KERN`）：
`symtab[8] → te_avtab → cond_list → role_trans → role_allow → filename_trans(≥25) →
ocontexts → genfs → range_trans(≥19) → type_attr_map`。

符号表顺序：`SYM_COMMONS, SYM_CLASSES, SYM_ROLES, SYM_TYPES, SYM_USERS, SYM_BOOLS,
SYM_LEVELS, SYM_CATS`（`SYM_NUM=8`）。策略版本宏表取自内核
`security/selinux/include/security.h` 与 `libsepol/.../policydb.h`，完整为
`BASE 15 / BOOL 16 / IPV6 17 / NLCLASS 18 / VALIDATETRANS·MLS 19 / AVTAB 20 /
RANGETRANS 21 / POLCAP 22 / PERMISSIVE 23 / BOUNDARY 24 / FILENAME_TRANS 25 /
ROLETRANS 26 / NEW_OBJECT_DEFAULTS 27 / DEFAULT_TYPE 28 / CONSTRAINT_NAMES 29 /
XPERMS_IOCTL 30 / INFINIBAND 31 / GLBLUB 32 / COMP_FTRANS 33 / COND_XPERMS 34 /
NEVERAUDIT 35`（35 为 libsepol 3.12.1 新增，permissive_map 后追加 neveraudit_map）。
`POLICYDB_VERSION_AVTAB_FTRANS=34` 曾被提出又于 2023-07 revert；`COND_XPERMS=34`
是 2024-10 新增的条件扩展权限版本。

`type_datum.properties` 位（`security.h`）：`TYPEDATUM_PROPERTY_PRIMARY=0x0001`、
`TYPEDATUM_PROPERTY_ATTRIBUTE=0x0002`。导入器据此区分 type / attribute。

夹具由 `make_sepolicy_fixture.py --all` 生成 **6 份**：v30~33 覆盖本工程 12 代画像的
policyvers 全范围，v34/v35 对应官方 `COND_XPERMS` / `NEVERAUDIT`（画像里无对应代际，
probe 会明确说明）。
v30(1237 B, ocon_num=7)、v31/v32(1339 B)、v33(1363 B, 紧凑 filename_trans)、
v34(1447 B, ocon_num=9, 6 条 avtab 规则 + 1 条条件 xperm 规则)、v35(1471 B,
含 neveraudit_map 位图)。每份都带非空
ocontext、1 条 genfs 路径、1 条 filename_trans、4 个 type_attr_map ebitmap 与
class `default_*` 字段；v30 起带 `AVTAB_XPERMS_IOCTLFUNCTION`，v34 另带
`IOCTLDRIVER` 与条件 `AVTAB_XPERMS`。
`sepolicy_probe.py --body` 会打印 `N / N 字节 (完整)`，表示解析器走到了
`policydb_read` 的最后一段，没有中途停止。

## `file_contexts.bin`（独立于 policydb 的第二个文件）

AOSP《建构 SELinux 政策》说明 `system/sepolicy` 与 `BOARD_SEPOLICY_DIRS` 下的
`file_contexts` 文本经 `sefcontext_compile` 级联编译成设备上的 `root/file_contexts.bin`；
它**不在** `/sys/fs/selinux/policy` 里。字段顺序取自
`libselinux/utils/sefcontext_compile.c` 的 "File Format" 注释、`label_file.h` 版本宏与
`label_file.c` 的 `load_mmap()`：

| 字段 | 说明 |
|---|---|
| `u32 magic` | `SELINUX_MAGIC_COMPILED_FCONTEXT = 0xf97cff8a` |
| `u32 version` | `1=NOPCRE_VERS 2=PCRE_VERS 3=MODE 4=PREFIX_LEN 5=REGEX_ARCH`（`MAX_VERS=5`） |
| `u32 len + bytes` | `>=2` 时 pcre 版本串（不含 nul）；`>=5` 时再跟 `regex_arch_string()`（如 `8-8-el`），架构不符只跳过预编译正则，非致命 |
| `u32 nstems` | 每项 `u32 stem_len`（不含 nul）+ `stem_len+1` 字节（含 nul） |
| `u32 nregex` | 每项：`u32 ctx_len`（含 nul）+ 原始上下文串；`u32 regex_len` + 原始正则串（已含 stem）；`u32 mode`（`>=3` 为 mode bits，`<=2` 为 mode_t）；`s32 stem_id`；`u32 has_meta_chars`；`u32 prefix_len`（`>=4`）；`u32 len + bytes` 预编译 PCRE 数据；`u32 len + bytes` study 数据 |

`label_file.h` 的 `spec_hasMetaChars()` 用元字符前的位置计算 `prefix_len`（遇 `\` 跳过
下一字符），`label_file.c` 的 `load_mmap()` 按 `stem_map_len`/`regex_array_len` 消费。

**匹配语义**（`label_file.c` / `regex.c`）：
- `compile_regex()` 把跳过 stem 后的表达式包成 `^...$`，用 `PCRE_DOTALL` 编译；新版
  `regex_prepare_data()` 走 `pcre2_compile(..., PCRE2_DOTALL | PCRE2_NO_AUTO_CAPTURE)`。
- `lookup_all()` **逆序**遍历 `spec_arr`（CIL 编译器按 least-to-most-specific 顺序输出，
  见 `cil_post_filecon_compare()`），命中即返回 —— 最后/最具体的匹配者胜。
- `compare_regex_spec()` 的排序键：`prefix_len` 高→低、总 regex 长度长→短、反向字母序、
  `file_kind`；`lookup_best_match()` 对别名也用 `prefix_len` 取最长固定前缀。

本工程 `file_contexts_bin.py` 逐字段解析这 5 个版本；`pcre_to_ere()` 先把 PCRE 串
**降级翻译**成 POSIX ERE（UKP 路径表的规范表示），`path_mode()` 再按「剩余部分不含元字符」
把 exact / 尾部 `.*` / 头部 `*` / 其余含元字符的表达式映射到 UKP `filecon` 的 mode 0/1/2/3。

| PCRE 构造 | POSIX ERE 降级 | 备注 |
|---|---|---|
| `(?:...)` | `(...)` | `REG_NOSUB` 不关心捕获 |
| `\d` `\D` | `[0-9]` `[^0-9]` | |
| `\w` `\W` | `[A-Za-z0-9_]` `[^A-Za-z0-9_]` | |
| `\s` `\S` | `[[:space:]]` `[^[:space:]]` | POSIX 字符类 |
| `\A` `\z` `\Z` | 去掉 | 外层已 `^...$` 锚定 |
| 前后向断言/原子组/命名组/内联标志/反向引用/`\b`/`\p`/`\Q`/懒惰量词 | 无 | 明确跳过并计数，打包器拒绝 |

CIL 层保留官方原始 PCRE 串（忠实输入），`ukp_pack` 调用同一 `path_mode()` 归一化成 ERE；
`ukp_dump` 写回时把反斜杠加倍以穿透 CIL tokenizer，保证编译→反编译→再编译字节级闭环。
C 侧 mode 3 用 `regcomp("^ere$", REG_EXTENDED|REG_NOSUB)` 编译，正则分支按 `prefix_len`/
总长度取最具体命中；`UK_FCONTEXT(1057)` 暴露四模式查找，未命中走 UKP 既有 ctx0 兜底
（官方是 `ENOENT`）。

## 官方版本上限

`libsepol/include/sepol/policydb/policydb.h` 与内核 `security/selinux/include/security.h`
（2024-10 补丁，v6.14 合并窗口）把 `POLICYDB_VERSION_MAX` 提到
`POLICYDB_VERSION_COND_XPERMS = 34`；用户态 libsepol 3.12.1 又新增
`POLICYDB_VERSION_NEVERAUDIT = 35`（"neveraudit domains"，仅 kernel policy +
`SEPOL_TARGET_SELINUX` 时在 `permissive_map` 后追加一个 `neveraudit_map` ebitmap），
官方用户态上限随之变为 35。某些发行版（如 Rocky Linux 10.1）的 `policy.35` 是
下游扩展，`security_policyvers()` 仍报内核侧上限。本工程 `policydb.py` 把 35 定义为
`POLICYDB_VERSION_MAX`，`sepolicy_probe.py` 对 `policyvers > 35` 标记 `above_max`
并明确打印「下游扩展/未来版本，按 v35 字段表尽力解析，不虚构新格式」。

## 与官方 libsepol 的双向交叉验证

`tools/cross_validate_libsepol.sh`（配合 `tools/libsepol_validate.c`，后者用官方公共
API `sepol_policydb_from_image` / `to_image`）固化了三条闭环：官方 `secilc` 产出的
v33 kernel policy 被本工程解析器完整消费；本工程 v30~v33 夹具被官方 libsepol 接受；
官方重新写出的二进制同样被本工程完整消费。系统 libsepol 3.4 的 `kern_vers` 范围是
15..33，v34/v35 只能靠 3.12.1 官方源码逐字段对照，脚本会明确打印 SKIP 及原因。
官方 `policydb_write` 会补 `type_attr_map` 的 degenerate 位等规范化内容，故
`to_image` 往返结果与输入并非字节恒等，但双方解析等价。

## 转换到 UKP 的映射与取舍

- `avtab datum` 位 `i` 对应 class 内权限 `value = i+1`，还原成 `(allow src tgt (class (p...)))`。
- `type_datum.properties & 1` 视为 attribute（libsepol `TYPEDATUM_PROPERTY_ATTRIBUTE` 位），
  其余为 type。
- **`type_attr_map` → `typeattributeset`**：内核以 `type value-1` 为下标存 ebitmap，
  位 `i` 表示 `attribute value = i+1`；导入器做转置得到每个属性的成员类型，
  生成 `(typeattributeset domain (untrusted_app app_data_file))`。
  `examples/imported_policy.ukl` 用 `UK_AVC_QUERY` 端到端验证属性展开确实生效
  （`app_data_file -> system_data_file:file read = 1`）。
- 条件节点只支持单 `COND_BOOL` 或 `COND_BOOL + COND_NOT`，分别映射为 CIL `if` / `ifnot`。
- **`AVTAB_XPERMS` → `allowxperm`**：把 `u32[8]` 位图还原成 `(driver<<8)|bit` 的 ioctl 值列表，
  生成 `(allowxperm SRC TGT (class (ioctl (0x8910-0x8911))))`；`ukp_pack.py` 按 driver
  分组编译进 UKP 可选尾段，`ukp_dump.py` 再反汇编还原，形成字节级闭环。
  `ukernel` 的 `UK_AVC_XPERM_CHECK(1050)` 按 AOSP `avc_has_extended_perms` 的语义
  先查基础 `ioctl` 权限、再查 256 位位图，拒绝时写 1400 审计、permissive 下放行。
  **IOCTLDRIVER** 按 checkpolicy `avrule_xperm_partialdriver` 的做法折叠：CIL 里整
  driver 写成 `0x8b00-0x8bff`，打包器识别 256 位全集后改写成 `specified=2`（位图位
  `d` 表示 driver `d`），反汇编再展开回范围，字节级闭环。
  **条件扩展权限**：v34 的 `cond_read_av_list` 用同一 datum 格式，导入器还原成
  `(if uk_debug (allowxperm ...))`，UKP 尾段的 `cond` 字段交给 `uk_cond_eval` 决策；
  `examples/cond_xperm_demo.ukl` 验证布尔关/开与 IOCTLDRIVER 位图外的拒绝。
- UKP 需要完整上下文串，导入器由类型名**启发式生成** `u:object_r:<type>:s0`，
  并对 `domain` 属性成员额外生成 `u:r:<type>:s0`；
  **ocontext/genfs 的文件路径标签 → CIL `filecon`**：`OCON_FS`/`OCON_FSUSE` 的 name、
  genfs 的 `fstype+path` 被导入（夹具得到 3 条 `filecon`），`OCON_ISID`/`OCON_NETIF`
  及 port/node/node6/ibpkey/ibendport 只统计不导入。
  **真机 `file_contexts.bin` 不在 policydb 内**，导入器用 `--file-contexts-bin` 附加解析
  （官方 magic/5 个版本宏/stems/regex 数组），`filecon` 引用未声明的 `u:object_r:<type>:s0`
  时打包器自动补齐 type/context；复杂 PCRE 正则经 `pcre_to_ere()` 降级翻译后以规范 ERE
  进 UKP 路径表 mode=3（`^...$` / POSIX ERE 教学近似），无 POSIX 等价构造跳过并报告。
- **keystore2 UID/AID 派生**：`system/security/keystore2/src/permission.rs` 的
  `check_key_permission` 按 `Domain` 选目标上下文 —— `APP` 把 `nspace` 无条件改写成
  `caller_uid`（`caller_uid != key.nspace` 报 perm），目标 `u:r:keystore:s0`；`SELINUX`
  走 `lookup_keystore2_key_context(nspace)`；`BLOB` 同 SELINUX 但额外查 `manage_blob`；
  `GRANT` 不调用 `selinux::check_access` 而用 access_vector；`KEY_ID` 先解析成 APP/SELINUX。
  `keystore2_engine.cpp` 的 `getNamespaceforCurrentUid()`：`AID_WIFI(1010) -> 102`，其余 `-> 0`。
  `keystore2_contexts.py` 与 `UK_KS2_KEYDESC(1056)` 实现这套派生，但不做真实密钥操作。
- `--api N` 注入本工程版本画像时，UKP 的 `policyvers` 会被画像值**覆盖**，导入器会明确打印提示
  （例如原始 policydb=30，API 30 画像=31）。

## 诚实边界（重要）

1. **已与官方 libsepol 3.4 双向交叉验证，但没有真机 `sepolicy` 样本**：
   `tools/cross_validate_libsepol.sh` 用官方公共 API 验证了「官方 secilc 产物 → 本工程
   解析」「本工程 v30~v33 夹具 → 官方接受」「官方重写二进制 → 本工程解析」三条闭环。
   系统 libsepol 3.4 的 `kern_vers` 只到 33，v34/v35 按 3.12.1 官方源码逐字段对照，
   未做二进制级复核；仍不能宣称「已验证可读任意真机策略」。
2. **头部探测可信，主体解析已走完全程**：`sepolicy_probe.py` 不带 `--body`
   时只走头部，这部分是官方 `policydb_read` 开头的逐字实现；`--body` 按上表的官方
   字段顺序逐段解析到 `type_attr_map`，6 个 policyvers 的夹具都验证消费完整。
   用官方 `security.h` / libsepol 3.4/3.12.1 源码校正了此前凭印象硬编码的
   `POLICYDB_STRING`、`MLS=16`/`AVTAB=17`、错误的版本名表、`properties & 1` 属性位
   （应为 `0x0002`）、`OCON_IBPKEY` 的 `u32[2]`（应为 `u32[4]`）、缺失的 class
   `default_*` 字段、kernel policy 各 datum 的 `u32` 个数与无条件书写的 MLS range/level，
   以及 compat 表 `ocon_num`——**这些是对真机策略 `policyvers>=27` 会整体错位的真 bug**。
   交叉验证还暴露并修正了夹具里 avtab key 引用 attribute、`user roles` 位图偏移
   两处不符合官方 `validate_policydb` 约束的问题。MLS range、constraints 内容仍未验证。
3. **不支持（或只统计）**：MLS policy、class constraints、role transitions /
   role allow / range transitions 的**内容**、ocontext 的 port/node/node6/ibpkey/ibendport
   具体字段（解析但不进 UKP）、module policy (`0xF97CFF8D`)、`POLICY_KERN` 之外的策略类型。
   解析器不再「遇到非零即停」，而是逐段走完并在 `unsupported` 里明确列出未导入项。
4. **导入是子集转换**：UKP v1 的 perm 池上限 64、无 MLS range；扩展权限放在
   `flags & 0x2` 标记的**可选尾段**（老 `flags=1` 文件字节不变），每 driver 256 位位图，
   只做 ioctl/nlmsg 值决策、不模拟真实驱动。因此即便主体解析成功，也只是把 TE 规则、
   属性映射、扩展权限与部分路径标签搬进本工程的教学/验证内核；
   `examples/imported_policy.ukl`、`examples/xperm_demo.ukl`、
   `examples/cond_xperm_demo.ukl` 与 `examples/filename_trans_demo.ukl` 验证这部分语义确实生效。
   `filename_trans` 现按官方 `kernel_to_cil` 格式还原成 `typetransition` 并进 UKP
   `flags & 0x10` 尾段，由 `UK_NAMETRANS(1055)` 做 exact 决策；prefix/suffix 形式被明确拒绝。

## 在真机/有 checkpolicy 的环境里怎么复核

```sh
# 1) 探测真机策略头部并与 12 代画像对照
adb pull /sys/fs/selinux/policy sepolicy.bin   # 或 vendor/etc/selinux/precompiled_sepolicy
python3 tools/sepolicy_probe.py --json sepolicy.bin

# 2) 用 libsepol 官方工具交叉核对解析结果
checkpolicy -b -F sepolicy.bin | head
seinfo -x sepolicy.bin

# 3) 导入并跑闭环（注意 --body 的「消费 N/N 字节 (完整)」与 unsupported 列表）
python3 tools/sepolicy_probe.py --body sepolicy.bin
python3 tools/import_sepolicy.py --api 37 --to-cil imported.cil --to-ukp imported.ukp sepolicy.bin
python3 tools/ukp_dump.py --check imported.ukp
python3 tools/ukp_dump.py --summary imported.ukp   # 关注 flags=3 XPERM 与 xperm_rules
./build/ukernel --api 37 --policy imported.ukp examples/xperm_demo.ukl
# 4) AOSP property_contexts / keystore2_key_contexts 官方语义复核
python3 tools/property_contexts.py --selftest
python3 tools/keystore2_contexts.py --selftest
python3 tools/ukp_pack.py --api 37 --property-contexts policies/property_contexts \
    --keystore2-contexts policies/keystore2_key_contexts -o imported_prop.ukp
./build/ukernel --api 37 --policy imported_prop.ukp examples/property_contexts_demo.ukl
./build/ukernel --api 37 --policy imported_prop.ukp examples/aosp_contexts_demo.ukl
# 4b) filename_trans 表 -> typetransition -> UKP 尾段 4
python3 tools/make_sepolicy_fixture.py sepolicy_v30.bin --vers 30
python3 tools/import_sepolicy.py --api 30 --to-cil imported.cil sepolicy_v30.bin
python3 tools/ukp_pack.py --api 30 --no-av-check -o imported_nt.ukp imported.cil
./build/ukernel --api 30 --policy imported_nt.ukp examples/filename_trans_demo.ukl
# 4c) file_contexts.bin 官方二进制格式 + keystore2 UID/AID 派生
python3 tools/file_contexts_bin.py --selftest
python3 tools/file_contexts_bin.py --check /root/file_contexts.bin   # 真机上 pull 出来的文件
python3 tools/import_sepolicy.py --api 37 --file-contexts-bin /root/file_contexts.bin \
    --to-ukp imported_fc.ukp sepolicy.bin
python3 tools/keystore2_contexts.py --derive selinux 1010 102 policies/keystore2_key_contexts
python3 tools/ukp_pack.py --api 37 \
    --property-contexts policies/property_contexts \
    --keystore2-contexts policies/keystore2_key_contexts -o imported_prop.ukp
./build/ukernel --api 37 --policy imported_prop.ukp examples/keystore2_namespace_demo.ukl
# 4d) file_contexts 复杂 PCRE -> 真实正则 (mode=3) / PCRE 降级翻译 / 1057 四模式查找
python3 tools/file_contexts_bin.py --to-cil fcb.cil /root/file_contexts.bin
./build/ukernel --api 30 --policy imported_fc.ukp examples/file_contexts_regex_demo.ukl
# 4e) 官方版本上限: policyvers > 35 明确报告为下游扩展
python3 tools/sepolicy_probe.py --json sepolicy.bin   # 关注 version_max / above_max
# 5) v34 COND_XPERMS 夹具的条件扩展权限 / IOCTLDRIVER 复核
python3 tools/make_sepolicy_fixture.py build/sepolicy_v34.bin --vers 34
python3 tools/import_sepolicy.py --api 30 --to-ukp imported34.ukp build/sepolicy_v34.bin
./build/ukernel --api 30 --policy imported34.ukp examples/cond_xperm_demo.ukl
```
