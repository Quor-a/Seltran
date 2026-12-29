# A64 ELF64 加载器（重定位 / 动态段 / 符号解析）

`--arm64 program.elf` 自动按魔数 `\x7fELF` 识别，`--arm64-elf` 可强制指定，
`--arm64-elf-bias 0x4000` 给 ET_DYN 指定加载基址。实现位于
`src/uk_arm64_asm.c` 的 `uk_arm64_load_elf()`，输出仍是与 raw bin 相同的
`uk_arm64_image` 平坦镜像，因此解释器、`--arm64-dis`、`--arm64-trace`、
SVC/SELinux 钩子全部复用。

## 官方结构与字段

来源：SysV gABI ELF64 结构布局、**ELF for the Arm 64-bit Architecture**
(AAELF64) 的处理器相关字段与重定位类型、LLVM `readelf`/lld 输出。

| 结构 | 尺寸 | 关键字段（字节偏移） |
|---|---|---|
| `Elf64_Ehdr` | 64 | `e_ident[16]`(0), `e_type`(16), `e_machine`(18), `e_version`(20), `e_entry`(24), `e_phoff`(32), `e_shoff`(40), `e_ehsize`(52), `e_phentsize`(54), `e_phnum`(56), `e_shentsize`(58), `e_shnum`(60), `e_shstrndx`(62) |
| `Elf64_Phdr` | 56 | `p_type`(0), `p_flags`(4), `p_offset`(8), `p_vaddr`(16), `p_paddr`(24), `p_filesz`(32), `p_memsz`(40), `p_align`(48) |
| `Elf64_Shdr` | 64 | `sh_name`(0), `sh_type`(4), `sh_flags`(8), `sh_addr`(16), `sh_offset`(24), `sh_size`(32), `sh_link`(40), `sh_info`(44), `sh_addralign`(48), `sh_entsize`(56) |
| `Elf64_Dyn` | 16 | `d_tag`(0, signed), `d_val`/`d_ptr`(8) |
| `Elf64_Sym` | 24 | `st_name`(0), `st_info`(4), `st_other`(5), `st_shndx`(6), `st_value`(8), `st_size`(16) |
| `Elf64_Rela` | 24 | `r_offset`(0), `r_info`(8), `r_addend`(16, signed) |

判定与约束（逐项在 `tests/run_tests.sh` 的负例里验证）：

- `EI_CLASS=2` (ELFCLASS64)、`EI_DATA=1` (LSB)、`EI_VERSION=1`；
  `e_machine=183` (EM_AARCH64)；`e_type=2/3` (ET_EXEC/ET_DYN)；
  `e_ehsize=64`, `e_phentsize=56`, `e_shentsize=64`。
- `PT_LOAD`：`p_filesz<=p_memsz`、`p_offset+p_filesz<=文件大小`、
  `p_vaddr ≡ p_offset (mod p_align)`（gABI）、`bias+p_vaddr+p_memsz` 不超
  64K 平坦地址空间（留 1K 栈）；`p_memsz>p_filesz` 的部分清零（BSS）。
- `e_entry` 4 字节对齐且在地址空间内；ET_EXEC 强制 `bias=0`，
  ET_DYN 的 `bias` 必须 0x1000 页对齐。
- `PT_DYNAMIC` 必须落在某个 `PT_LOAD` 的文件范围内。

## 动态段与重定位

`DT_*` 标签（gABI / AAELF64）：`DT_NULL=0`, `DT_NEEDED=1`,
`DT_PLTRELSZ=2`, `DT_STRTAB=5`, `DT_SYMTAB=6`, `DT_RELA=7`,
`DT_RELASZ=8`, `DT_RELAENT=9`, `DT_STRSZ=10`, `DT_SYMENT=11`,
`DT_PLTREL=20`, `DT_JMPREL=23`。

`DT_SYMENT` 必须为 24、`DT_RELAENT` 必须为 24、`DT_RELASZ`/`DT_PLTRELSZ`
必须是 24 的整数倍；`DT_PLTREL` 必须为 `DT_RELA`。
`DT_NEEDED` 只记录库名（第二遍解析，因动态条目顺序无保证），教学版不加载
外部 `.so`；节头表里的 `SHT_DYNSYM` 节 (`sh_entsize=24`) 用来取符号总数
——`DT_SYMTAB` 本身不带长度。

| 类型 | 值 | 语义 |
|---|---|---|
| `R_AARCH64_NONE` | 0 | 不改动目标 |
| `R_AARCH64_ABS64` | 257 | `*P = S + A` |
| `R_AARCH64_COPY` | 1024 | 需外部共享对象，教学版拒绝 |
| `R_AARCH64_GLOB_DAT` | 1025 | `*P = S + A` |
| `R_AARCH64_JUMP_SLOT` | 1026 | `*P = S + A`（立即绑定，不做延迟 PLT） |
| `R_AARCH64_RELATIVE` | 1027 | `*P = B + A` |

`B` = 加载基址（`bias`），`A` = `r_addend`，`S` = 符号地址：
`st_shndx==SHN_ABS(0xfff1)` 时取 `st_value`，否则 `bias+st_value`；
`st_shndx==SHN_UNDEF(0)` 即未定义外部符号，报出符号名、`DT_NEEDED` 库名与
重定位类型后拒绝。`r_offset` 是 vaddr，写目标为 `bias+r_offset`（8 字节小端）。

## 夹具与对照

`tools/gen_aarch64_elf.py` 按上述字段布局构造 ELF；生成的两个黄金文件
可用 `readelf -h -l -d -r -s -S` 完整核验，`tests/arm64_elf_check.py`
再按写死的官方常量逐字节对照 Ehdr/Phdr/Shdr/DT_*/dynsym/RELA/GOT：

- `tests/arm64_elf_exec.elf`：ET_EXEC 静态，2 个 PT_LOAD，第二个
  `p_memsz` 比 `p_filesz` 多 0x100（BSS），无 `PT_DYNAMIC`；
  payload `examples/arm64_elf_exec.s` 断言文件映射、BSS 清零与 `e_entry`。
- `tests/arm64_elf_pie.elf`：ET_DYN，2 个 PT_LOAD + `PT_DYNAMIC`，
  `DT_NEEDED=libuk.so`，4 个 dynsym，`.rela.dyn` 5 条 + `.rela.plt` 1 条，
  GOT 文件初值为 `0xAAAAAAAAAAAAAAAA` 哨兵。
  payload `examples/arm64_elf_pie.s` 用 PC 相对 (`adr`) 与相对差值断言，
  使同一份代码在 `bias=0/0x4000/0x8000` 下都通过：
  RELATIVE 结果必须随 bias 移动、SHN_ABS 符号不加 bias、NONE 槽保持哨兵。

## 教学边界

不建模 `PT_INTERP`、`.so` 依赖加载、PLT 延迟绑定、IFUNC/TLSDESC、
`DT_HASH`/`DT_GNU_HASH`、符号版本与 GNU_RELRO；不处理 `SHT_REL` (无 addend)、
TLS 重定位与 `R_AARCH64_COPY`。异常值、FPCR 舍入与 DIT 同样不在范围内。
