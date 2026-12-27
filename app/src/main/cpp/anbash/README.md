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
| 是 | 自带解析器、展开器、执行器、作业表、行编辑器、40+ 个内建 |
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
- **★ 第 27 轮数组与参数算子**：索引数组 `a=(x y z)`、`a[i]=v`、`a+=(...)`、`${a[i]}`/`${a[@]}`/`${#a[@]}`/`${!a[@]}`；关联数组 `declare -A m`、`m[k]=v`、`m=([k]=v ...)`、`${m[$k]}`（下标展开算术/变量）、`unset 'm[k]'`；`declare -p` / `typeset -p` 输出 bash 同形（`declare -A m=([a]="1" )`、`declare -a a=([0]="1" [1]="2")`、`declare -- x="hello"`）；无冒号参数算子 `${x-d}` `${x:-d}` `${x=d}` `${x+d}` `${x?msg}` 与带冒号版完整一套；`declare -i` 的 `+=` 走算术加（`n=5; n+=3 → 8`）
- **★ 第 27 轮嵌套自调**：`bash -c …` / `bash 脚本` 在设备 PATH 没有 bash 时直接 `execv("/proc/self/exe")`（同一份 anbash），不再掉进引擎桥去抢外层已持有的锁（旧实现 20s 超时 124）；`bash --help`/`-h`/`-?` 打印用法+内建表，未知选项明确报错退 2，`-c` 缺参数报错退 2
- **★ 第 28 轮边角修复**：复合命令（`while`/`for`/`if`/`case`）上的输入重定向 `<`/`<<<`/`< <(...)` 生效；`${a[@]:off[:len]}`/`${a[*]:...}` 数组按元素切片（负偏移、负长度、稀疏跳过）；任意 fd 数字前缀重定向（`3>file`/`3<&0`/`exec 3>&-` 持久、关闭已关 fd 报错且 `$?=1`）；heredoc/here-string 挂任意 fd（修掉 tmpfile 抢占目标 fd 号被 `fclose` 关掉的坑）；`read` 重写（裸 `read(2)`，支持 `-r -a -n -N -d -u -p -t -s`，无变量名进 `REPLY` 原样保留空白，末变量收剩余整段保留内部空白，`-n/-N` 按 UTF-8 字符计，`-t` 用 `poll` 超时返回 142，EOF 无分隔符返回 1 但仍赋值）；`mapfile`/`readarray`（`-t -n -s -O -u -d`，`-O` 保留原数组其它元素，`-n 0` 不限）；`set -o pipefail`（`set -o` 可打印、`-eo pipefail` 选项簇）；除零真报错退 1（`$((1/0))`/`$((5%0))` 不再静默算成 0）；`base#digit` 进制常量（2..64，`16#FF=255`、`2#1010=10`、`64#_=63`，越界位报错）；`$'...'` ANSI-C 引用（`\t \n \r \e \a \b \f \v \\ \' \" \? \xHH \nnn \uHHHH \UHHHHHHHH \cX` 与续行）；`${#s}`/`${s:off:len}` 按 UTF-8 字符（中文/emoji 不再按字节切成乱码）；循环/复合命令退出码正确落 `$?`（`while read … done < f` 正常 EOF 后返回循环体末条状态，不再漏出最后一次 `read` 的 1）
- **内建（`bash help` 看全表）**：`cd pwd echo printf export declare typeset unset set read mapfile readarray test [ : local let expr getopts true false type command help exit eval exec source . jobs fg bg wait umask shift break continue return history alias unalias trap getprop setprop selapi rga sel`
- **★ 接线（第 12 轮）**：`selapi` 内建把展开好的 argv 直连 Seltranshell 的 `tools/query.py`（`stats/version/class/member/shell`），ROOT 从 `/proc/self/exe` 上溯三级推导，可用 `SELTRANSHELL_ROOT` 覆盖；fork+wait 保证不替换 shell 自身，因此 `$(selapi stats)` 也能用。反向：`query.py shell <关键词>` 从 `BRIDGE.json` 查本 shell 的源码面。详见 `INTEGRATION.md`。
- **交互**：自研行编辑（termios + VT100，无 readline）：光标移动、退格、Ctrl-A/E/K/U/D/C/L、历史上下翻、Tab 补全（内建名 / PATH 可执行文件 / 路径）
- **Android 特化**：`getprop`/`setprop` 内建，`__ANDROID__` 下直接调 Bionic `__system_property_get/set`；默认 `PATH` 为 `/system/bin:/system/xbin:/vendor/bin:/sbin`

## 真跑证据

```
make                        # gcc -std=c11 -O2 -Wall -Wextra
python3 tests/run_tests.py  # 合计 281 项，0 失败
python3 tests/verify_anbash.py
```

**281 项**覆盖 26 组：basic 12 / expand 35 / control 27 / builtin 39 / io 33 / array 31 / assoc 8 / paramop 5 / nested 6 / cli 5 / expr 10 / arith 4 / bg 4 / dbracket 23 / psubst 14 / pipe-feed 6 / trap 5 / command 3 / select 3 / coproc 2 / heredoc-big 1 / script 1 / stdin 1 / android 1 / noncompat 1 / interactive 1。每条都真起进程、真比对 stdout 与退出码；交互组真开伪终端发按键；`cli` 组覆盖 `--help`/`-h`/`--version`/未知选项/`-c` 缺参，`nested` 组把 `PATH` 设为不存在 bash 的目录真验自执行。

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
11. 第 27 轮（真机压测报告）：`declare -A m; m[name]=x; echo ${m[name]}` 正常，但 `declare -p m` 仍旧格式（无 `-A`）、`declare -A m=([a]=1 [b]=2)` 复合赋值的 `[k]=v` 没被解析（整串当普通元素）、`declare -A m=(...)` 在 parser 里无条件删 `words[0]` 把 `declare -A` 两个词一起吃掉；`${m[$k]}`/`${a[$i]}` 下标不展开；`${x-default}`/`+`/`?` 无冒号算子吐字面 `-default}`；`a+=(3 4)` 被当命令名报 `No such file`；`n=5; declare -i n; n+=3` 字符串拼成 `53`；`x=hello; declare -p x` 误带 `-x`（前缀赋值一律传 `exported=1`）
12. 第 27 轮嵌套挂起 20s（rc 124）：`bash -c` 在 anbash 内 `execvp("bash")` ENOENT → 走引擎桥 → Java 侧 `runLine` 要拿的锁正被外层 `bash` 命令持着 → 互等。改成 ENOENT 且命令名是无路径的 `bash`/`anbash` 时 `execv("/proc/self/exe", cmd)`
13. 第 27 轮 `bash --help` 挂死：`main.c` 只认 `-c`/`--version`/脚本文件，`--help` 落进「读 stdin 整段」分支，tty 下永远等。加 `--help`/`-h`/`-?` 输出用法+内建表；未知选项报错退 2
14. 第 28 轮复合命令输入重定向全失效：parser 把 `< file` 挂到了 `N_WHILE`/`N_FOR`/`N_IF`/`N_CASE` 的 `redirs`，但执行器只对 `N_CMD`/`N_GROUP`/`N_SUBSHELL` 调 `apply_redirs` → `while read < file`、`while … < <(cmd)`、`if read < file` 全读到空。改成这些节点有 redirs 时统一先 apply、退出后 restore，并按水位回收进程替换
15. 第 28 轮 fd 重定向不可用：词法只认写死的 `2>`/`2>>`/`2>&`，`3>file` 被切成「数字词 + `>`」→ `exec 3>f` 把 `3` 当 exec 的参数报 `No such file`；执行侧 `exec` 还照常 restore 把重定向恢复掉。改成词法识别「纯数字紧贴重定向」、parser 解析 fd 前缀、`exec` 无命令时保留重定向；另修 `echo x >&3` 在 fd3 刚被关掉时备份 `dup(1)` 抢占 3 号导致 `dup2(3,1)` 把 stdout 备份复制回 stdout（重定向静默失效）、`>&-` 对已关 fd 静默成功、`exec 3<<<x` 时 `tmpfile()` 拿到 3 号又被 `fclose` 关掉、重定向失败不置 `$?`
16. 第 28 轮除零静默算 0：`eval_arith` 的 `ok=0` 被忽略，`$((1/0))` 打 0 且 rc=0。给算术求值器加错误标记（`err=2` 除零），`$(( ))` 失败时报「除以零」并置非零退出（不执行该命令），`(( ))` 在条件里进 else 分支
17. 第 28 轮 `$'...'`/进制/UTF-8/数组切片：`$'a\tb'` 不转义还吞掉首字符；`16#FF` 被 `strtol(base 0)` 读成 16；`${#s}`/`${s:1:1}` 按字节算把汉字切乱；`${a[@]:1:2}` 拿 `\x01` 拼成的串去切字节得 `er`。分别补 ANSI-C 转义、base#digit 解析、按 UTF-8 码点计数/定位、按元素切片（`*` 用 IFS 首字符连接，`IFS=` 时直接拼接）
18. 第 28 轮 `read`/`mapfile`/`pipefail`：`read -a` 不填数组、无变量名报错而非进 `REPLY`、末变量把内部多个空格压成一个；`mapfile`/`readarray` 找不到掉桥 20s 超时 124；`set -o pipefail` 不生效。重写 `read`（支持 `-a -n -N -d -u -p -t`、裸 fd 读取、EOF 语义与 bash 对齐）并新增 `mapfile`/`readarray` 内建；`Ctx` 加 `opt_pipefail`，管道取最右非 0 状态
19. 第 28 轮残留「循环退出码」：`N_WHILE`/`N_FOR`/`N_IF`/`N_CASE` 直接 `return s` 却从不写 `c->last_status`，`while read … done < f; echo $?` 把最后一次条件 `read` 遇 EOF 的 1 漏给 `$?`（bash 应得循环体末条状态或 0）。`run_node_inner` 统一把节点返回值写回 `last_status`（重定向失败路径同样置 1）
20. 第 28 轮残留「引擎桥死锁」：anbash 只能由 SeltranShell 的 `bash` 命令拉起（CmdsBash），外层命令正持着主引擎锁等 anbash 退出；桥线程回调解 `app`/`hub`/`wifi`/`capability` 等引擎命令时再去抢同一把锁 → 互等，20s 后被 AnbashRunner 强杀（真机现象：`app` 直接挂到超时）。Java 侧给引擎桥配独立 Shell 实例 + 独立锁（`SeltranShellEngine.runBridgeLine`，8s 等锁上限），`Shell(ctx, true)` 不碰主终端状态（不关主终端的 watch）；`SeltranEngineBridge` 改走它 → anbash 里 `bash -c "app info"` 等引擎命令可用，不再挂死

详见 `docs/DESIGN.md`。

## 边界（如实）

- 本目录内附带的 `anbash` 是 **host x86-64 真编译证据**；Android arm64 可执行文件由 `scripts/build-anbash-android.sh` 用 NDK（API 28+）产出到 `app/src/main/jniLibs/arm64-v8a/libanbash.so`，随 Seltran APK 安装后在真机跑（`tests/run_tests.py` 跑的是 host 版，断言与真机同源）
- `getprop`/`setprop` 在 host 上是 `ANBASH_PROP_*` 环境变量回退，**不代表 Android 属性行为**
- 仍与 bash 有差（如实）：`${x@A/@a/@K/@k/@E/@P}` 与 `${!prefix*}` 不支持（原样/空）；读非交互脚本时 alias 会展开（bash 不展开，我们更宽松）；`${x@Q}` 对控制字符用单引号字面（bash 用 `$''`）；`set -e` 只豁免 `if`/`while`/`until` 条件与 `&&`/`||` 短路左侧，未覆盖 bash 全部豁免规则（取反 `!`、管道中间段）；`${s:off:-len}` 负长度按「到倒数 len 处」处理（bash 直接报 substring expression < 0）；`read -t 0` 不做「只探测不消费」的特殊处理；here-doc 不支持 `<<-` 去 tab 与 `<<'EOF'` 禁止展开（明确报错）
- 第 15 轮参数修饰的**修饰词按字面取，不二次展开**（`${V#$P}` 的 `$P` 不当变量），`#`/`%` 用 `fnmatch`，`/` 替换是 `strstr` 字面子串而非 glob；修饰词内不支持嵌套 `}`
- 大小写正则抽声明行？——**不适用**：这是编译器编译的 C 程序，不是正则扫描器
- 行编辑用 VT100 转义，需要支持 ANSI 的终端
- 命令替换移除尾部换行；单文件/单词规模有意限制（函数表 256、作业表 128、历史 512）

## 文件

| 路径 | 内容 |
|---|---|
| `src/*.c`（11 个） | util / lexer / parser / exec / builtin / lineedit / android / selapi / rga / bridge / main |
| `include/anbash.h` | 公共结构与接口 |
| `Makefile` | host 真编译与测试入口 |
| `Android.bp` | AOSP 树内 `cc_binary` |
| `CMakeLists.txt` | 可选 NDK 交叉编译入口 |
| `tests/run_tests.py` | 281 项真跑套件 |
| `tests/verify_anbash.py` | 六层校验器（含造坏副本反证） |
| `docs/ANBASH.html` | 自包含可搜索手册 |
| `docs/DESIGN.md` / `docs/ANDROID_BUILD.md` | 设计与构建说明 |

## 许可

Anbash 自研代码 MIT（见 `LICENSE`）。不含任何 GNU bash / mksh 源码，不含第三方商业工具授权内容。
