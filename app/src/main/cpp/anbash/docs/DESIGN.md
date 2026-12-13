# Anbash 设计说明

## 定位

「安卓只有 shell 没有 bash，自研一个安卓 bash 出来，不是做兼容是开发出来安卓自己的 bash」。

拆成三条硬约束：

1. **原生**：C11 + Bionic libc，编成 ELF，可进 AOSP 树
2. **自研**：词法/语法/展开/执行/行编辑全部自己写
3. **非兼容层**：不调用任何外部 shell 来解释用户命令

第三条是最容易被「看起来完成了」糊弄过去的：只要 `system("...")` 或 `execvp("sh", {"sh","-c",...})`，功能测试全过，但那不是自研 shell。所以项目里专门放了**源码级反证 + 运行时陷阱反证 + 造坏副本反证**三层。

## 分层

```
main.c      入口：-c / 脚本文件 / REPL / stdin；初始化 Ctx、继承 environ、读 .anbashrc
parser.c    Token → AST（N_LIST/ANDOR/PIPE/CMD/IF/FOR/WHILE/CASE/FUNC/GROUP/SUBSHELL/ASSIGN）
lexer.c     scan_word（引号 mask）+ 展开引擎 + 算术递归下降
exec.c      AST 执行、重定向保存/恢复、管道 fork 链、作业表、函数层、命令替换捕获
builtin.c   33 个内建 + 别名表（全在自身进程内）
lineedit.c  termios raw + VT100 + 历史 + 补全（内建名 / PATH / 路径）
android.c   __ANDROID__ 下 Bionic property；host 显式标注回退
util.c      动态字符串、变量表、作用域
```

### quote mask

`scan_word` 产出的 `Word` 是 `text` 与等长的 `quoted` 两条数组：

- `'s'` 单引号内
- `'d'` 双引号内
- `'e'` 转义/字面（含 `$(...)` 内部与反引号内部）
- `0` 未引用

展开阶段再产出第二套 `XBuf` mask：

- `'u'` 未引用展开结果 → **参与 IFS 字段拆分与 glob**
- `'q'` 双引号内展开结果 → 不拆分
- `'l'` 字面/单引/转义 → 不拆分、不 glob

这是「`"a  b"` 不能被拆成两个参数」的关键：**拆分是 mask 的属性，不是字符的属性**。第 8 轮刚修过的「把解析器属性当文件属性」，在编译器项目里换了个形态又出现一次。

## 真修过的 bug 与根因链

| # | 现象 | 根因 |
|---|---|---|
| 1 | `echo $(( 2 + 3 * 4 ))` 输出乱码 | `$(` 内部按空格断词，`$((` 被拆散；`expand_word` 越界读 mask |
| 2 | `echo "a  b" c` → `a b c` | IFS 拆分误把 `'l'` 区也算进去 |
| 3 | `set -- a b c; echo $1` 乱码 | 指向内建的临时 argv，内建返回即失效 |
| 4 | `for` 里 `break` 无效 | `N_LIST` 没检查 `break_n/continue_n/return_n` |
| 5 | 编译报 `conflicting types for ar_shift` | 9 个算术优先级层缺前置声明，隐式 `int()` |
| 6 | ASAN heap-buffer-overflow | `param_expand` 未闭合时 `*end` 指到分配区外 |
| 7 | `printf "%s=%d\n"` 输出字面 `\n` | 格式串转义未处理 |
| 8 | 终端红rawn 破坏已显示文本 | `redraw` 用空格覆盖整行再移光标 |

第 1 条的 ASAN 栈是真定位到的：`expand_word src/lexer.c:483` 读 mask 越界，分配点在 `scan_word → binit`。修法不是「加点偏移」，而是把 `$(...)` 整段（含嵌套括号、引号、空格、换行）收进同一个 Word，交给 `param_expand` 递归解析。

第 8 条属于测试自身的错：pty 用例把 `<TAB>` 当字面字符串发、退格后补了两个字符，输出自然是错的。**不是实现错，改测试**。这条单独记，避免把「修测试」包装成「修实现」。

## 第 12 轮：完整接线 Seltranshell ↔ Anbash

两条方向都在**运行时**连通，不是只写文档：

| 方向 | 入口 | 实现 |
|---|---|---|
| Anbash → Seltranshell | `selapi stats` / `selapi class …` / `$(selapi version 16)` | 新增内建 `bi_selapi`，从 `/proc/self/exe` 上溯三级定位 ROOT（可 `SELTRANSHELL_ROOT` 覆盖），`fork` 后 `execvp("python3", {"python3", ROOT/tools/query.py, <展开好的 argv>…})` |
| Seltranshell → Anbash | `query.py shell selapi` / `query.py shell --kind builtin` | `query.py` 新增 `shell` 子命令，读 `BRIDGE.json`（`tools/shell_bridge.py` 从真实源码抽 69 条带 `file:line` 的面） |

**关键设计**：`selapi` 必须 `fork+wait`。直接用 `execvp` 会替换掉 shell 自身——REPL 里执行一次就退出，命令替换也拿不到子进程 stdout。这个 bug 在动手前就按执行模型推出来了，真跑 `$(selapi version 16)` 验证通过。

**不是兼容层的理由**：Anbash 仍自己切词、展开、建 AST；`selapi` 收到的是**已展开的 argv**，交给的是只读查询 CLI，不经 `sh`/`mksh` 二次解析。第 11 轮的三层反证在接线后复跑仍全绿（源码级 / 陷阱 PATH / 造坏副本）。

`BRIDGE.json` 的 69 条：`builtin 34 / syntax 12 / exec_branch 12 / expand 7 / wire 4`，每条 `file:line` 回放要求落在**非注释、非空**的真实代码行。第一版生成器踩了老坑：正则把注释里复述「只有未引用展开区」「必须 fork」的句子当成了证据，回放失败——修成跳过注释行找真代码，不是放宽断言。

## 第 15 轮：参数修饰与 set -e / -u

第 12 轮是「接线」，14 轮是「库的去重」，这轮回到 shell 本体，补 README
边界里自己写明「未实现」的两组能力。

**参数修饰**（`lexer.c:param_expand`，`${VAR:-word}` 分支之前）：

| 形式 | 实现 |
|---|---|
| `${V#p}` / `${V##p}` | 前缀删最短 / 最长匹配，逐长度构造候选交 `fnmatch(3)` |
| `${V%p}` / `${V%%p}` | 后缀删最短 / 最长匹配，同一套候选逻辑反向取 |
| `${V/p/r}` / `${V//p/r}` | `strstr` 字面子串首替换 / 全替换，`Buf` 增量拼 |

`#`/`%` 与 `case` 共用 `fnmatch` 语义；`/` 是字面替换，不做 glob——这个差别写进边界，不冒充 bash 全兼容。修饰词按字面取，不二次展开。

**`set -e` / `-u`**：`Ctx` 加 `opt_errexit / opt_nounset / in_cond / nounset_hit`。
`bi_set` 的 `-e/-u/+e/+u` 真开关（旧版 `if (a[1][0]=='-') return 0` 是忽略）。

- `-e` 判定放在 `N_LIST` 循环里，但 `in_cond > 0`（`if`/`while`/`until` 条件）豁免；`N_ANDOR` 整体豁免、改由该分支只检查**真正执行了的右侧**，所以 `false && echo x` 不退出而 `true && false` 退出
- `-u` 在 `param_expand` 取到未定义变量时报错并置 `exit_requested` + `nounset_hit`；`run_source` 显式返回 1，避免「报了 unbound 却 rc=0」；`${V:-w}` 与带修饰的形式按 bash 语义豁免

**两个真 bug 是动手跑出来的，不是想出来的**：`strchr(":#%/", *p)` 在 `*p='\0'` 时返回末尾 `'\0'` 指针而非 NULL（经典 C 陷阱），会让裸 `$V` 误豁免；`-e` 第一版把 `N_ANDOR` 的整体返回值当失败，`false && echo x` 误触发。都先写进 bug 链再修，不是放宽断言。

`tests/run_tests.py` 加 8 项（修饰 4 / 选项 4），**56 → 64 项**；`verify_anbash.py` 的六层与集成校验器里的 `合计 56 项` 口径全同步，主 README 章节数字由 `build_catalog.py` 动态重算。

## 非兼容层反证（三层）

**A 源码级**：`tests/verify_anbash.py` 扫 8 个 `.c`，命中 `/bin/bash`、`/system/bin/sh`、`system(`、`popen(`、`wordexp(`、`readline`、`curses`、exec 外部 sh 任一即失败。

**B 运行时陷阱**：`PATH` 指向只含 5 个陷阱脚本的目录，脚本一旦被调用就写 `TRAP`。跑 `if`/`for`/`$(...)`/`$((...))`/引号/函数/`case`，要求 `TRAP` 不存在且输出全对。

**C 造坏副本**：复制整个项目，把 `main.c` 里 `run_source(&CTX, src)` 换成 `execvp("sh", ...)`，重新 `make`；要求
- 坏副本**先能编译**（否则「失败」不算数）
- 陷阱 PATH 下 `TRAP` 命中
- 测试套件在坏副本上 `noncompat` 组失败

C 是最关键的一层：它证明 A/B/测试套件不是空转。

## 明确不做

- GNU bash 专有语法（`[[ ]]`、数组、`declare`、`coproc`、进程替换 `<(...)`）
- 完整 POSIX `set -e/-u/-x`、`trap`、`getopts`、信号作业控制的全部语义
- here-doc `<<`：按 `<<<` 语义简化（单行内容 + 换行进管道）
- `${VAR#...}` `${VAR%...}` `${VAR/../..}` 等参数修饰
- 多字节/宽字符行编辑（按字节处理）
- 反编译、逆向任何第三方程序 —— 本工程不涉及

## 与 REA 主页那句话的关系

你贴的 REA 主页写着 *results include the evidence and limitations behind each conclusion*。这个工程照此办理：每条「已实现」都对应真跑用例或源码位置；每条「未实现/未验证」写进边界，不把 host glibc 编译说成 Android 真机编译，不把环境变量回退说成 Bionic 属性。

## 校验

```
python3 tests/verify_anbash.py
```

六层：源码不变量 / 真编译 + 64 项 + ASAN / 造坏副本反证 / Android 构建与 `__ANDROID__` 分支 / 文档边界 / 包独立性。
