# Anbash — 安卓自己的 shell

> **本工程已合入 Seltranshell**（`extra/anbash/`），不再单独交付 `Anbash.zip`。
> 合入口径与集成校验见 `extra/anbash/INTEGRATION.md` 与
> `tools/verify_anbash_integration.py`。

> **Anbash 不是 GNU bash 的移植，也不是兼容层。**
> 它是从零写出来的一个 shell：自己切词、自己建语法树、自己展开、自己 fork/exec。
> 不转发给 `bash`/`sh`/`mksh`，不链接 readline / ncurses，不依赖 toybox 做语法解析。

## 为什么做这个

AOSP 自 IceCreamSandwich 起用 **mksh** 作 shell，自 Marshmallow 起大部分命令由 **toybox** 提供；官方签名与 toybox 命令表里 `bash` 命中为 **0**。常见的「安卓上跑 bash」其实有两条路：交叉编译 GNU bash，或装 Termux 后 `pkg install tmux`/`bash`。两者都不是「安卓自己的 bash」。

Anbash 走第三条：**按 shell 语言规则独立实现一个原生可执行程序**，用 Bionic libc 编译，放进 AOSP 树就是系统自带组件。

## 它是什么 / 不是什么

| | |
|---|---|
| 是 | 原创 C11 实现、可独立运行的 ELF、Android 原生组件候选 |
| 是 | 自带解析器、展开器、执行器、作业表、行编辑器、34 个内建 |
| 不是 | GNU bash / mksh / ash 的移植、补丁或包装 |
| 不是 | 兼容层：`system()` / `popen()` / `wordexp()` / exec 外部 sh 全部没有 |
| 不是 | 声称 100% POSIX 或 bash 全兼容（见边界） |

## 已实现

- **词法**：单/双引号、转义、quote mask、`$(...)` / 反引号内空格不切词
- **展开**：`$VAR`、`${VAR:-w}`、`${VAR:=w}`、`${#VAR}`、`$? $$ $! $# $0..$9 $@ $*`、`$(cmd)`、`` `cmd` ``、`$((算术))`、`~`、字段拆分、glob `* ? []`
- **★ 第 15 轮参数修饰**：`${V#p}` / `${V##p}` 前缀删最短/最长、`${V%p}` / `${V%%p}` 后缀删最短/最长（`fnmatch(3)`，与 `case` 同语义）、`${V/p/r}` 首替换 / `${V//p/r}` 全替换（字面子串）
- **★ 第 15 轮 `set -e` / `set -u` / `set +e` / `set +u`**：`-e` 在非条件上下文失败即退出，豁免 `if`/`while`/`until` 条件与 `&&`/`||` 短路左侧；`-u` 对未定义变量真报错并给非 0 退出码，`${V:-w}` 与带修饰的形式按 bash 语义豁免
- **算术**：`+ - * / % << >> & ^ | && || == != < > <= >= ?: ()`，变量递归取值
- **语法**：`;` `&` `&&` `||` `|`、`> >> < 2> 2>> &> <<<`、分组 `{ }`、子 shell `( )`、`if/then/elif/else/fi`、`for/in/do/done`、`while`、`until`、`case/esac`、函数（`f() { }` 与 `function f { }`）
- **执行**：`fork/execvp` 外部命令、管道、重定向保存/恢复、后台作业、`jobs`/`fg`/`bg`/`wait`、命令替换与子 shell 捕获 stdout
- **内建 34 个**：`cd pwd echo printf export unset set read test [ true false type help exit eval exec source . jobs fg bg wait umask shift break continue return history alias unalias getprop setprop selapi`
- **★ 接线（第 12 轮）**：`selapi` 内建把展开好的 argv 直连 Seltranshell 的 `tools/query.py`（`stats/version/class/member/shell`），ROOT 从 `/proc/self/exe` 上溯三级推导，可用 `SELTRANSHELL_ROOT` 覆盖；fork+wait 保证不替换 shell 自身，因此 `$(selapi stats)` 也能用。反向：`query.py shell <关键词>` 从 `BRIDGE.json` 查本 shell 的源码面。详见 `INTEGRATION.md`。
- **交互**：自研行编辑（termios + VT100，无 readline）：光标移动、退格、Ctrl-A/E/K/U/D/C/L、历史上下翻、Tab 补全（内建名 / PATH 可执行文件 / 路径）
- **Android 特化**：`getprop`/`setprop` 内建，`__ANDROID__` 下直接调 Bionic `__system_property_get/set`；默认 `PATH` 为 `/system/bin:/system/xbin:/vendor/bin:/sbin`

## 真跑证据

```
make                        # gcc -std=c11 -O2 -Wall -Wextra
python3 tests/run_tests.py  # 合计 64 项，0 失败
python3 tests/verify_anbash.py
```

**64 项**覆盖 10 组：basic 12 / expand 19 / control 11 / builtin 12 / io 5 / script 1 / stdin 1 / android 1 / noncompat 1 / interactive 1。第 15 轮新增 8 项（参数修饰 4 / set -e -u 4）。每条都真起进程、真比对 stdout 与退出码；交互组真开伪终端发按键。

**★ 反证它不是兼容层**：把 `PATH` 指向只含陷阱脚本的目录（陷阱脚本名为 `bash`/`sh`/`toybox`/`mksh`/`ash`，一旦被调用就写 `TRAP` 文件），再跑 `if`/`for`/`$(...)`/`$((...))`/引号/函数/`case`。结果 `TRAP` 不存在、输出全对。校验器还会**造一份坏副本**（把 `-c` 入口改成 `execvp("sh", ...)`），确认坏副本被陷阱抓到、且测试套件在坏副本上失败——证明测试不是空转。

**ASAN**：7 条关键用例无内存错误。

## 途中真修过的 bug

1. `$(...)` 内部按空格断词 → 算术/命令替换输出乱码；改成整段进同一 Word
2. 双引号内展开结果被字段拆分 → `"a  b"` 变 `a b`；改成只有未引用展开区 `'u'` 参与 IFS 拆分
3. `set --` 指向内建临时 argv → 位置参数变乱码；改成复制持久化数组并保留 `$0`
4. `break/continue/return` 不中断命令列表 → 循环里 `if` 后的命令仍执行
5. `parse_sig` 类坑的变体：`token_free` 写成 `t.word`、`ar_shift` 等 9 个算术层缺前置声明
6. `$(( 算术 ))` 未闭合时 `*end` 越界 → ASAN 报 heap-buffer-overflow
7. `printf` 的 `\n` 未转义；`echo` 前导空格；`redraw` 用空格擦屏破坏已显示文本
8. pty 测试把 `<TAB>` 当字面字符串发、退格后补了两个字符 → 测试自身错，不是实现错
9. 第 15 轮 `-u` 第一版把 `${V:-w}` 也判成 unbound（bash 语义是豁免）；且 `strchr(":#%/", *p)` 在 `*p='\0'` 时返回末尾指针而非 NULL，差点让裸 `$V` 被误豁免
10. 第 15 轮 `-e` 第一版在 `N_LIST` 里看到 `N_ANDOR` 整体返回 1 就退出，导致 `false && echo x` 误触发；改成只检查真正执行了的右侧

详见 `docs/DESIGN.md`。

## 边界（如实）

- **未在 Android 真机或 NDK 交叉编译**，本机验证是 glibc/x86-64 + gcc；`Android.bp` / `CMakeLists.txt` 是编译入口，未实跑 `m anbash`
- 本目录内附带的 `anbash` 是 **host x86-64 真编译证据**，不是 Android 可执行文件；要上真机请按 `docs/ANDROID_BUILD.md` 用 AOSP / NDK 重编
- `getprop`/`setprop` 在 host 上是 `ANBASH_PROP_*` 环境变量回退，**不代表 Android 属性行为**
- 不是完整 POSIX shell：`set -x`、trap、信号作业控制的完整语义、here-doc `<<`（按 `<<<` 语义简化）未实现；`set` 其余单字母选项按旧行为忽略
- 第 15 轮参数修饰的**修饰词按字面取，不二次展开**（`${V#$P}` 的 `$P` 不当变量），`#`/`%` 用 `fnmatch`，`/` 替换是 `strstr` 字面子串而非 glob；修饰词内不支持嵌套 `}`
- `set -e` 只豁免 `if`/`while`/`until` 条件与 `&&`/`||` 短路左侧，未实现 bash 全部豁免规则（如取反 `!`、管道中间段）
- 大小写正则抽声明行？——**不适用**：这是编译器编译的 C 程序，不是正则扫描器
- 行编辑用 VT100 转义，需要支持 ANSI 的终端
- 命令替换移除尾部换行；单文件/单词规模有意限制（函数表 256、作业表 128、历史 512）

## 文件

| 路径 | 内容 |
|---|---|
| `src/*.c`（8 个） | util / lexer / parser / exec / builtin / lineedit / android / main |
| `include/anbash.h` | 公共结构与接口 |
| `Makefile` | host 真编译与测试入口 |
| `Android.bp` | AOSP 树内 `cc_binary` |
| `CMakeLists.txt` | 可选 NDK 交叉编译入口 |
| `tests/run_tests.py` | 64 项真跑套件 |
| `tests/verify_anbash.py` | 六层校验器（含造坏副本反证） |
| `docs/ANBASH.html` | 自包含可搜索手册 |
| `docs/DESIGN.md` / `docs/ANDROID_BUILD.md` | 设计与构建说明 |

## 许可

Anbash 自研代码 MIT（见 `LICENSE`）。不含任何 GNU bash / mksh 源码，不含第三方商业工具授权内容。
