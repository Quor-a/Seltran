# Seltran

> 一个住在 Android 设备里的 AI 助手：原生 Kotlin / Jetpack Compose 写成的对话客户端，
> 把模型、终端、系统 shell、内置浏览器、脚本引擎与设备事件全部接进同一套工具调用循环。

**当前版本 v1.0.4**（versionCode 88） · 包名 `com.seltran` · minSdk 26 / targetSdk 34 · ABI `arm64-v8a` · release 签名 `CN=Seltran`

[![Release](https://img.shields.io/badge/release-v1.0.4-8a6a4f)](../../releases/latest)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-2f6f4f)](LICENSE)
[![Compose](https://img.shields.io/badge/UI-Jetpack%20Compose-4285f4)](https://developer.android.com/jetpack/compose)
[![Kotlin](https://img.shields.io/badge/Kotlin-1.9-7f52ff)](https://kotlinlang.org)

<p align="center">
  <img src="docs/assets/demo.gif" width="300" alt="Seltran 演示：内置浏览器抓页、SeltranShell 查设备、后台虚拟屏刷抖音">
</p>

<p align="center"><sub>24 秒实录 · 内置浏览器抓页 → SeltranShell 查设备与运行状态 → 后台虚拟屏刷抖音并出分析表 → 终端</sub></p>

---

## 目录

- [一、这是什么](#一这是什么)
- [二、安装与升级](#二安装与升级)
- [三、功能全景](#三功能全景)
  - [3.1 对话与模型](#31-对话与模型)
  - [3.2 思考强度引擎](#32-思考强度引擎)
  - [3.3 灵魂、记忆与用户画像](#33-灵魂记忆与用户画像)
  - [3.4 主动能力：人格主动开口 / 事件钩子 / 长任务](#34-主动能力人格主动开口--事件钩子--长任务)
  - [3.5 工具系统](#35-工具系统)
  - [3.6 内置浏览器](#36-内置浏览器)
  - [3.7 终端：Alpine + PRoot + 真 PTY](#37-终端alpine--proot--真-pty)
  - [3.8 SeltranShell 系统命令台](#38-seltranshell-系统命令台)
  - [3.9 脚本匣 SeltranBox](#39-脚本匣-seltranbox)
  - [3.10 工具包 KaleidoBox](#310-工具包-kaleidobox)
  - [3.11 自动化：定时任务与工作流](#311-自动化定时任务与工作流)
  - [3.12 后台虚拟屏](#312-后台虚拟屏)
  - [3.13 网络与外联](#313-网络与外联)
  - [3.14 多媒体、看屏与语音](#314-多媒体看屏与语音)
  - [3.15 文档与工作区](#315-文档与工作区)
  - [3.16 应用内更新检测](#316-应用内更新检测)
- [四、技术架构](#四技术架构)
  - [4.1 分层与模块](#41-分层与模块)
  - [4.2 一次对话的完整链路](#42-一次对话的完整链路)
  - [4.3 进程模型](#43-进程模型)
  - [4.4 数据层](#44-数据层)
  - [4.5 网络层](#45-网络层)
  - [4.6 UI 层](#46-ui-层)
  - [4.7 关键设计决策与踩过的坑](#47-关键设计决策与踩过的坑)
- [五、目录结构](#五目录结构)
- [六、权限清单](#六权限清单)
- [七、构建](#七构建)
- [八、许可证](#八许可证)
- [九、注意与免责](#九注意与免责)

---

## 一、这是什么

Seltran 不是一个"套 WebView 的聊天壳"。它是一个**本地优先**（local-first）的原生 Android 应用：

- **没有我方服务器**。对话、文件、脚本产物、抓包记录全部留在本机应用私有目录；模型请求由客户端直连你自己配置的服务商（DeepSeek / 硅基流动 / 通义千问 / OpenAI / Ollama / 任意 OpenAI 兼容端点）。
- **UI 全部是原生 Compose**。全 App 统一**液态玻璃**（白色奶白玻璃）：背景 `liquidWallpaper()` 是一整块极浅冷白玻璃（`#FCFCFC → #FAFAFA → #F8F8F8`），每个组件由 `glass_surface.agsl`（API 33+ AGSL `RuntimeShader`）按屏幕坐标重算**同一套背景公式**，沿圆角矩形 SDF 法线做中心放大 + 边缘向内折射 + 轻微色散 + 内缘厚度暗带 + 左上亮棱 —— 组件是"背景这块玻璃上的一处局部透镜隆起"，不是盖在背景上的白板卡片；AGSL 不可用时自动回退到 `frost()` 奶白半透明玻璃。字阶深墨四档，颜色只留给语义（成功 / 危险 / 警告）。状态栏 / 导航栏统一不透明白 `BAR_WHITE = #FCFCFC`（与玻璃顶缘受光同源，避免 MIUI/HyperOS 右侧灰圆角底板）。无 H5、无跨端框架、无远程配置下发。
- **模型能真的动这台手机**。终端、shell、无障碍、悬浮窗、浏览器自动化、定时任务、事件监听都作为工具暴露给模型，走同一套 function calling 循环；每一步调用在界面上都可审计（工具名、参数、耗时、结果）。
- **能力全部可拆可关**。工具按"来源"分组授权，用户只勾选这次想让 AI 碰的部分；高权限通道（Shizuku / root / ADB）不授权也能正常聊天。

一句话概括设计取向：**把"AI 能做什么"写成可读的代码，而不是藏在提示词里。**

---

## 二、安装与升级

- **下载**：见 [Releases](../../releases/latest)。APK 文件名为 `Seltran-<版本>.apk`，例如 `Seltran-1.0.4.apk`。
- **覆盖升级**：release 签名固定为 `CN=Seltran`（SHA-256 `063b982f…19c7`），**可以直接覆盖安装**，不丢数据、不需要卸载。
- **构建指纹**：包内 `BuildConfig.BUILD_STAMP` 形如 `build-<时间戳> commit-<短哈希>`，与仓库 commit 一一对应 —— GPL 分发义务里的"对应源码"就靠它核对。
- **应用内更新检测**（v1.0.0 起）：「设置 › 关于 Seltran › 检查更新」直接查 GitHub Releases 公开接口，有新版可下载并校验后交给系统安装器。详见 [3.16](#316-应用内更新检测)。
- **首启**：进入后先配一个模型（`设置 › 模型与服务商`），其它权限都可以后面按需再给。普通对话只需要网络；要用 shell / root 级能力才需要配提权通道。

---

## 三、功能全景

### 3.1 对话与模型

| 能力 | 说明 |
|---|---|
| SSE 流式 | 逐 token 渲染；「停止」立即生效，不残留半行状态；失败可一键重发 |
| 多服务商 | 内置预设 + 完全自定义 Base URL / Key / 模型名 / 系统提示词 / 温度 / topP |
| 400 自愈 | 服务商对历史消息或参数挑剔时，自动裁剪后重发一次，而不是把错误直接甩给用户 |
| 上下文管理 | 环形占用表显示窗口余量；临近上限自动压缩（保留结论、丢中间过程）；按 token 估算用量 |
| 富文本 | Markdown、代码高亮、表格、离线 Mermaid 思维导图/流程图、LaTeX 公式、图片与附件预览 |
| A2UI 富卡片 | 模型不只回文字：可返回结构化卡片（列表/表单/按钮），由原生组件渲染 |
| 反问用户 | 模型遇歧义时弹原生选择项（`ask_user`），而不是在正文里写"你要 A 还是 B" |
| 子 Agent | `delegate_task` 派发独立任务给子 Agent，主线程立即返回，不阻塞当前回合 |
| 会话管理 | 多会话、置顶、重命名、删除、导出；空对话欢迎页随机推荐 177 条可执行提示词（13 个分类，每次进入/清空/切换都会重抽） |

### 3.2 思考强度引擎

多数客户端把"思考强度"当成一个开关，Seltran 把它当成**协议翻译问题**：不同服务商对"让模型多想一会儿"的表达方式完全不同。

- **6 种方言**：`reasoning_effort` 字段 / `enable_thinking` 布尔 / `thinking: {type}` 对象 / Anthropic 兼容风格（`thinking: {type,budget_tokens}`）/ OpenRouter 风格 / 完全自定义 JSON。
- **五档亮度**：`auto` `off` `low` `medium` `high`。`auto` 按模型名与 provider 推断方言。
- **可核对**：改动即时预览**真正会下发的 JSON**；可实测该参数是否被服务商接受；可强制指定方言；可填自定义 JSON 覆盖推断结果。
- 推断逻辑集中在 `data/ReasoningEngine.kt`，UI 只读结果，不在界面里散落 provider 判断。

### 3.3 灵魂、记忆与用户画像

"灵魂"是分层拼装的系统提示词，层级从稳定到易变：

```
身份认知 → 角色设定 → 灵魂动态画像（beliefs / despises / standards）
        → 聊天设定 → 标签 → 语音风格 → 长期记忆 → 本轮技能正文
```

- **动态画像**：`SoulEvolution` 从对话里沉淀 beliefs / despises / standards，**写在注释块里隔离**，绝不覆盖用户手写部分。
- **记忆**：`MemoryBridge` 提供长期记忆读写工具（`memory`），可开关、可检索、可手动清理。
- **用户画像**：独立存储（`UserProfileDialog` 可编辑），不与人设混在一起。
- **灵魂孵化**：`SoulIncubator` 支持从一段描述生成一张可用的人格卡；内置四张默认卡。
- **注入时机**：技能正文只在**发请求那一刻**拼进 prompt，不落库、不上屏；历史消息按结尾定界串精确剥离，避免"技能正文被当成对话内容回灌"。

### 3.4 主动能力：人格主动开口 / 事件钩子 / 长任务

这一组是回答「AI 能不能不只被动等指令」的核心 —— 回答的是"AI 能不能不只被动等指令"。

#### ① 主动发言（`data/Proactive.kt`）

人格自己找你说话。旧实现有四个**结构性**缺陷（没有灵魂卡就放弃、没有会话就放弃、卡片开关默认关、夜间静默 + 20 分钟门槛叠加），导致"开关是开的但永远不响"。现在：

- 卡片默认允许；没有会话时**自建**一条；默认安静门槛降到 12 分钟。
- 三道闸门防止变成骚扰：**许可**（总开关 + 卡片开关）、**时间**（距上次发言 ≥ 门槛 / 不在 23:00–08:00 静默 / 未超每日上限）、**上下文**（有值得说的事才说）。
- `AlarmManager` 每 15 分钟兜底唤醒：进程被系统杀掉后心跳协程会消失（`START_STICKY` 只保证服务重建，不保证协程还在）。
- **判定过程可读**：`recentLog` 记录"为什么没说"，面板直接看，不靠猜。

#### ② 事件钩子（`hooks/`）

规则只有三件事：**什么事件** → **什么条件** → **做什么**。

| 事件 `kind` | 条件 `match` 含义 | 示例 |
|---|---|---|
| `sms` | 关键词，`\|` 分隔，空=全部 | `急\|转账\|验证码` |
| `notification` | 关键词 | `会议\|老板` |
| `location_enter` / `location_exit` | `纬度,经度,半径米` | `31.2304,121.4737,300` |
| `battery_low` | 电量阈值 | `20` |
| `charging` / `unplugged` | 无需条件 | — |
| `network_wifi` / `network_mobile` / `network_offline` | SSID（可空） | `Office-5G` |
| `screen_on` / `screen_off` / `unlock` | 无需条件 | — |
| `time` | `HH:mm` 或 `HH:mm-HH:mm` | `08:00` / `22:30-23:30` |
| `app_foreground` | 包名（可空=任意） | `com.tencent.mm` |

| 动作 `action` | 行为 |
|---|---|
| `speak` | 让人格基于这件事主动说一句（走 `Proactive.speakOnEvent`） |
| `notify` | 直接发通知，`name` 是标题、`payload` 是正文 |
| `prompt` | 把 `payload` 当用户指令交给**后台长任务**执行，不占用界面 |
| `workflow` | 跑一条已有的自动化工作流，`payload` 是工作流 id |

工程细节：

- `NotificationListenerService`（`BIND_NOTIFICATION_LISTENER_SERVICE`）监听通知；`SMS_RECEIVED` 只在 `BROADCAST_SMS` 权限下接收（防伪造广播）；Android 8+ 隐式广播一律**动态注册**。
- 前台应用靠无障碍的 `TYPE_WINDOW_STATE_CHANGED` 推断，不申请 `PACKAGE_USAGE_STATS`。
- 网络状态用 `registerDefaultNetworkCallback`，位置用 `LocationManager` PASSIVE 定位（不额外耗电）。
- 每条规则有 `cooldownMin` 冷却（默认 30 分钟）、`allowQuiet` 是否允许在静默时段触发、`fireCount` / `lastFired` 统计；通知事件环形缓冲 300 条防内存膨胀。
- 规则持久化在 `SharedPreferences`（JSON），`HookEngine` 是唯一执行入口。

#### ③ 长任务自主执行（`data/Autonomous.kt`）

对话框里的一轮任务挂在 `viewModelScope` 上，用户一切后台、一关界面，ViewModel 被清理，协程取消 —— 做到一半全部报废。这里把"跑长任务"从界面剥离：

- 执行体跑在 `AppScope`（Application 级 `SupervisorJob` + `Main.immediate`）上，界面销毁不影响。
- 预算：**最多 24 轮 / 20 分钟 / 每轮 ≤ 8 次工具调用**；每轮结束 `persist()`，进程被杀也知道做到哪。
- 每步写进 `Task.steps` 并更新通知栏进度 —— 用户退出 App 也看得见它在干活。
- 结果写进一条**新会话**，回来能看到完整过程。
- **不做"重启后自动续跑"**：被杀就标 `interrupted`，不静默重放有副作用的操作（例如已经发出去的消息）。

### 3.5 工具系统

工具是 Seltran 的核心抽象。架构上有两条硬规则：

1. **单一注册中心**（`net/ToolCatalog.kt`）：一次性聚合所有来源的真实工具定义，每条带 `source` id；来源 id → 工具白名单的翻译**只在这里发生**。
2. **单一分发点**（`net/ToolDispatch.kt`）：所有入口（对话框、悬浮宠物语音、长任务）都走同一个 `execute()`，判据是"本模块声明了该工具"，不是"名字以 `phone_` 开头"这种猜测。统一在 `Dispatchers.Default` 执行，`ensureActive()` 让取消立即生效，失败如实回给模型。

| 来源 | 模块 | 覆盖能力 |
|---|---|---|
| 内置 | `Tools` | 时间、计算、随机数、联网搜索、记忆、通知、反问、子 Agent、更新检测、`linux` 终端、`seltranshell` |
| 手机 | `PhoneTools`（20 个工具） | 设备信息、联系人、短信、通话记录、日历、媒体库、定位、闹钟、应用管理、设备状态、文件、屏幕、系统设置、工作区、`adb_shell` / `root_shell`、插件、虚拟屏、用户画像 |
| 多媒体 | `MediaTools`（6 个） | `screenshot` / `vision` / `image_gen` / `video_gen` / `enable_screen_capture` / `screen_capture_status` |
| 语音 | `VoiceTools` | `speak`（朗读 / 多音色 / 停止） |
| 主动能力 | `HookTools` | 事件钩子增删改查、长任务启动与查询 |
| 提醒 | `NotifyTools` | 系统提醒、息屏提醒（不需要任何特权，只要通知权限） |
| 文档 | `DocumentTools` | 生成真正的 docx / xlsx 文件并作为附件回到对话 |
| 浏览器 | `BrowserTools` | 单工具 `browser(actions=[…])`，整批动作一次执行完再回结果 |
| 自动化 | `AutomationTools` | 定时任务（once / RRULE）+ 工作流（图引擎） |
| 工具包 | `KaleidoBoxTools` | 单工具 `kaleidobox`，动作走 `action` 参数 |
| 脚本匣 | `SeltranBoxTools` | 单工具 `seltranbox`，动作走 `action` 参数 |
| MCP | `McpManager` | `mcp_*` 前缀，把外部 MCP 服务器的工具原样接进来 |
| 连接器 | `ConnectorManager` | `conn_*` 前缀，读取 `assets/connectors/*.json` 声明的 REST 工具 |
| APK 插件 | `PluginManager` | 第三方 App 通过 `ContentProvider` 注册工具，名字自动命名空间化 |

> **"一个工具、多个动作"是一条刻意的规矩**：浏览器、脚本匣、工具包、语音都只暴露一个工具名，动作放在参数里。模型一次调用就能完成"看状态 → 执行 → 拿结果"，省 token，也让整段操作有原子语义。

### 3.6 内置浏览器

基于系统 Chromium WebView 的完整浏览器（可设为系统默认浏览器），并且对 AI 完全开放：

- **渲染健壮性**：`onRenderProcessGone` + `viewGeneration` 计数，渲染进程崩溃后按代重建 WebView，而不是整页白屏；`onPageCommitVisible` 之后才注入脚本，避免注入到被丢弃的文档。
- **文件上传**：`onShowFileChooser` 真接 SAF，能选文件、能拍照。
- **外部协议**：`tel:` `mailto:` `intent:` 等交给系统，不再死在内置页。
- **抓包**：`shouldInterceptRequest` 记录请求（只记录不重发）；页面内 `fetch` / `XHR` 用 `clone()` 后读取，不消耗原响应体；记录 NetRecord / ConsoleRecord，**250ms 批量 flush**，不逐条刷 UI。可导出 HAR。
- **爬虫**（`BrowserCrawler.kt`）：按选择器批量抽取、翻页、去重、结构化输出；与脚本匣的 `crawler` 共用抽取语义。
- **开发者工具**（`BrowserDevTools.kt` + `BrowserDevPanel.kt`）：类 DevTools 面板 —— 网络列表（方法/状态/耗时/大小/请求头/响应体）、Console、DOM 查询、元素拾取（点一下拿到选择器与计算样式）、页面信息、脚本注入执行。
- **远程调试**：debug 包下 `setWebContentsDebuggingEnabled(true)`，可用桌面 Chrome 的 `chrome://inspect` 直连。
- **悬浮入口**：`BrowserFloat.kt` 提供悬浮球，从任意界面唤起浏览器。

### 3.7 终端：Alpine + PRoot + 真 PTY

无 root 的完整 Linux 用户态：

```
TerminalScreen (Compose)
  → LinuxBridge（兼容层，对外 API 不变）
  → TtyBridge（完整运行时）
      ├─ linkNativeLibs()     nativeLibDir 里的静态 ELF → usr/bin 建软链（跟随到 apk_data_file）
      ├─ createBusyboxSymlinks()  铺 129 个 applet 软链
      ├─ extractAssets()     Alpine 3.24 aarch64 tarball（3.9 MB）
      ├─ prepareGuestRootfs() 宿主侧直接执行 nativeLibraryDir/libbash.so 跑 install_alpine（不开 proot）
      └─ buildProotLaunch()  proot -r rootfs ... /bin/sh -l（--bind nativeLibDir:/seltran/native-lib）
  → Pty.start(proot...)   JNI forkpty → execvpe
```

**三条铁律（违反就黑屏 / Permission denied）**：

1. **proot 必须是 PTY 的直接子进程**，不能经宿主 bash 中转 —— 否则 loader 注入 `PEEKDATA` 失败。
2. **静态 ET_EXEC 不能按 PIE 做门控**：这些二进制 `e_type=2` 且无 `PT_INTERP`，内核 `binfmt_elf` 直接映射执行；误判成"需要解释器"就会跳过建链，`exec` 到不存在的文件。
3. **宿主侧任何直接 exec 的可执行体必须在 `nativeLibraryDir`（`apk_data_file`），`filesDir` 下只允许软链、绝不实体拷贝 ELF**：`targetSdk 34` 落在 `untrusted_app` 域，AOSP sepolicy `neverallow` 禁止 app 直接执行 `app_data_file`（`filesDir`）下的 ELF（Android SELinux W^X），即便 `chmod 755` / `canExecute()=true` 也会 `Permission denied`。因此 `prepareGuestRootfs()` 直接执行 `nativeLibraryDir/libbash.so`，proot 侧加 `--bind=$nativeLibDir:/seltran/native-lib`。

**完整 CLI 交互**：Tab 上下文补全（`CliComplete`）、↑↓ 历史与草稿恢复、快捷键行（`↵ | && > >> " ' # $ * ~ ; \`）、完整 SGR ANSI 渲染、多行/特殊符号粘贴逐条执行（`BasicTextField maxLines=12` + `Shell.splitStatements()` 按 `;` / `\n` 切分、跳过 `#` 注释 + `TtyBridge.run()` 归一化 CRLF）。多会话标签页（`TermSessions`）分别存档输出、历史、草稿，切换会话重建 PTY（底层仍单 PTY，前台进程会终止，输出与历史不丢）。

**内置 Alpine 版 CLI（`sel` / `seltranshell`）**：终端 guest `/usr/local/bin/sel` 与 `seltranshell` 是同一脚本的两个名字，把整行命令做 URL-safe base64 后经 `127.0.0.1:$SELTRAN_STORAGE_PORT/exec?b64=...&token=...` 宿主桥交给进程内 SeltranShell 引擎执行（延迟约 26ms），打通「两套 shell 隔离」：终端脚本可直接编排全部系统能力（`sel settings/exec/dumpsys/pm/content`、`sel ukernel`、`sel bash -c`）。HTTP 状态码透传业务退出码（200/400），输出统一补尾换行；复合命令用 `sel "exec sh -c '...'"` 或 Alpine 本地 `&&` 组合。

PTY 原生库已重写为 Rust（`rust/crates/pty`、`rust/crates/seltran-pty`，`forkpty` 挂 PTY，构建脚本 `scripts/build-rust-native.sh`，Gradle 构建自动调用）；自研 shell `anbash` 的 C 源码在 `app/src/main/cpp/anbash/`。

#### 存储挂载（TermStorage）

终端里的「存储」不是只有 `/seltran`：`TermStorage` 把 Android 侧各种存储接进 proot（终端页快捷键「存储」管理，或终端内 `selmount`）：

| 来源 | guest 路径 | 方式 | 说明 |
|---|---|---|---|
| 共享存储 | `/sdcard`、`/storage/emulated/0` | 直接 bind | 需要「所有文件访问」；未授权时只读 `/mnt/ext`（应用外置目录） |
| 工作区（DocumentsProvider / SAF） | `/workspace`（+`/mnt/doc/workspace`） | 镜像 + 双向增量同步 | 用户在设置里选的 SAF 目录；未选则 bind 应用内 `workspace/` |
| 自定义 DocumentsProvider 目录 | `/mnt/doc/<名字>` | 镜像 + 双向增量同步 | 终端「存储」→ 添加 SAF 目录；tree URI 持久授权 |
| 本机目录 bind | `/mnt/host/<名字>` | 直接 bind | 任意 App 可读目录（如 `/sdcard/Download/xxx`） |
| 对象存储（S3 兼容） | `/mnt/s3/<名字>` | 镜像 + 双向增量同步 | AWS S3 / R2 / MinIO / OSS·COS 的 S3 端点；自实现 SigV4 |
| 可移动卷（SD/U 盘） | `/mnt/vol/<卷名>` | 直接 bind | 自动探测可读卷 |

- **为什么 SAF / S3 是镜像不是 FUSE**：无 root 拿不到 `/dev/fuse`，proot 不提供内核文件系统接口；宿主侧（Kotlin）负责与 DocumentsProvider / S3 通信，镜像落在 `filesDir/mounts/<id>/` 再 bind 进 guest。终端按普通目录读写即可。
- **同步语义**（保守、不传播删除）：远端新增/更新 → 下拉；本地新增/改动 → 上传；两边都改 → 本地备份成 `*.local-<时间戳>` 后以远端为准；本地删除不删远端（会被拉回）；单文件上限 SAF 256MB / S3 512MB，超限跳过并计数。
- **触发**：终端启动后自动同步（`autoSync`）、终端「存储」面板「立即同步 / 全部同步」、终端内 `selmount sync [名字|all]`（走 `127.0.0.1` 随机端口 + 随机 token 的宿主桥，仅经环境变量 `SELTRAN_STORAGE_PORT/TOKEN` 传给终端进程）。
- **`selmount`**：`ls` 挂载表、`path <名字>` 打印 guest 路径、`sync` 立即同步、`tsv` 原始表（`/etc/seltran/mounts.tsv`）。
- **生效时机**：proot 的 `--bind` 在启动时固定；新增/删除/停用/改名挂载后面板会自动重建终端（运行中的命令会中断）。
- **对外暴露（`SeltranDocumentsProvider`）**：Seltran 自己也注册了 SAF 文档提供者（`authority = com.seltran.documents`，`MANAGE_DOCUMENTS` 保护）。系统「文件」App / 任意 SAF 选择器侧栏会出现 **Seltran** 根（摘要「可用空间：xx GB」），下辖「终端主目录」（guest `~` → alpine rootfs `/root`）、「终端共享」（`filesDir/proot_home`，guest `/mnt/shared`）、「工作区」（`filesDir/workspace`）；支持列目录、读写打开、新建文件/目录、删除、重命名。文档 id 为 `root` 或 `terminal|shared|workspace[/相对路径]`，全部做 canonical 包含校验（指向树外的符号链接一律拒绝）；终端 rootfs 未解压时不主动 mkdirs，避免破坏 TtyBridge 的首次解压判定。
- 已知边界：S3 只支持 path-style / virtual-host 二选一（面板有开关），端点只填协议+主机（可带端口），不支持带路径前缀的反向代理；对象存储大文件同步是整文件读写而非分片；不提供 rename/delete 传播。

### 3.8 SeltranShell 系统命令台

进程内直调 Binder / AIDL 的 shell —— 回答"这台机器现在到底是什么状态"；要真去改系统，用 `exec` 借提权通道跑真实命令。

- **命令族**：`sysprop` `settings` `service` `dumpsys` `binder` `pm` `am` `appops` `provider` `intent` `reflect` `hidden` `svcdeep` `diag` `propwatch` `watch` `death` `iface` `reach` `shelluid` `ssaid` `solib` `sig` `parcel` `keys` `find` `grep` …（`help` 看全部）。
- **标准 CLI 环境与手册命令**：`env [前缀]` 查看/按前缀筛持久化 shell 变量（重启 App 仍在，存 `Prefs`）、`export KEY=VALUE` 持久化配置、`unset KEY...` 删除、`which <命令>`（`-a`）定位内置命令并给出一句话用法、`man [-l] [命令]` 离线分类手册、`jobs` 查 watch/propwatch 后台任务。配合 Tab 上下文补全、↑↓ 历史、快捷键条、多会话标签与完整 SGR ANSI 渲染，构成完整交互式 CLI。
- **融合 ADB shell（SeltranShell 页顶栏「融合 / ADB」切换）**：`SeltranShellEngine.runUnified(line, forceAdbShell)` 统一入口 —— 融合模式下内置命令与别名走进程内引擎，其余标准 shell 命令自动借特权通道（Shizuku / root / 无线 ADB / USB ADB）以 shell(2000) 执行；ADB 模式强制整行走该通道。于是 SeltranShell 同时是「系统接口 shell」与「ADB shell 终端」，复合命令用 `exec sh -c '...'` 交给真 sh 解析。
- **接入面命令族**（public SDK 里本来就有、只是没人接进工具循环的那一层）：
  `content`（联系人/日历/通话记录/短信/媒体，11 个内容别名）、`camera`（列表/特性/手电筒）、
  `keyguard`（锁屏状态 + 解锁）、`pip`（画中画）、`alarm`（下个闹钟/建闹钟/倒计时）、`ime`（输入法列表与切换）、
  `sms`（发短信/算条数）、`tel`（拨号/电话状态）、`bt`（蓝牙状态/已配对/改名）、`mic`（录音出 WAV）、
  `overlay`（悬浮窗）、`notify full`（全屏通知）、`sensor read/steps`（传感器读数/计步）。
  这一层的结论：「**限制太多**」的大头不在 Android 不给，而在接入面没接 —— 权限早就在 manifest 里声明了。
  调用被拒一律如实说缺哪个权限，不把「用户没授权」说成「系统不给」。
- **连通性与系统面命令族**（第二批接线，`CmdsLink` + `CmdsCapability`）：
  `wifi`（state/info/scan/ip/link；扫热点前会先报「定位总开关关着」而不是给空表）、
  `loc`（定位开关/provider/最后已知位置，且明说那是缓存不是实时）、`nfc`、
  `traffic`（`TrafficStats`，**零权限**，自开机累计）、`tts speak`（语音播报）、
  `datetime`（时间/时区/12-24 制/时区列表）、`navmode`（三键/两键/手势 + 手势返回灵敏度）、
  `bgact`（后台起界面：先 `check` 判限制，再 `start`，静默失败也说得清）、
  `capability`（见下）。
- **`capability`：能力许可矩阵（这一条是本项目「接线」的闭环）**。
  悬浮窗、精确闹钟、电池优化白名单、使用情况访问、所有文件访问、通知监听、无障碍 ——
  这七类**不走 `checkSelfPermission`**，用 `perm self` 查永远显示「没有」。
  `capability` 按各自真实判据（`Settings.canDrawOverlays`、`AlarmManager.canScheduleExactAlarms`、
  `PowerManager.isIgnoringBatteryOptimizations`、`AppOpsManager.checkOpNoThrow`、
  `Environment.isExternalStorageManager`、`Settings.Secure` 键）逐项判真假，
  `capability open <项>` 直接跳对应系统设置页。并且严格区分两件事：
  **「设备根本没这个能力」** 与 **「有，但用户还没在设置里打开」** ——
  后者能开、只是没开，说成「系统不给」会让人直接放弃。
- **`api`：AOSP public API 面查询（第三批接线，把「凭记忆写 API」这件事从根上掐掉）**。
  索引从 AOSP 五层签名抽出来：**132,572 条唯一 API / 7,016 类 / API 24-36**，
  每条带层归属（public / system / module-lib / system-server / test）与 API 区间。
  `api check <名字>` 是判定口径核心 —— **退 0 才算 public 能编译**；
  只在 system/module-lib 层出现时如实说「能查到名字但 public 编译不到」，
  这就是「签名层 ≠ 实现层」，不能说成「系统不给」。
  本项目踩过的实例全部能被它拦住：`Settings.Secure.INPUT_METHOD`（真名 `DEFAULT_INPUT_METHOD`）、
  `CameraManager.getTorchMode`（全层 0 命中）、`TelephonyManager.getNetworkTypeName`（全层 0 命中）、
  `ACTION_REQUEST_SCHEDULE_EXACT_ALARM`（在 `Settings` 不在 `AlarmManager`）。
  另有 `api class` / `api sig` / `api limits` / `api tiers` / `api dir`。
  索引格式是**前缀压缩**（18 MB → 7 MB），C 与 Kotlin 各自顺序解码，共用同一份文件。
- **`bash`：Anbash —— 安卓自己的 shell**（原创 C11 实现，92 KB 原生可执行文件）。
  不依赖 rootfs / proot / busybox，装完即用；`bash -c '<脚本>'` 直接跑。
  它自己切词、自己建语法树、自己展开、自己 fork/exec，**不转发给 bash/sh/mksh**，
  不用 `system()`/`popen()`/`wordexp()`。已实现参数修饰 `${V#p}`/`${V%p}`/`${V/p/r}`、
  `$(...)`、`$((算术))`、glob、`if/for/while/case`、函数、管道、重定向、`set -e/-u/-x`，
  内建含 `selapi` 与 `rga`（`bash help` 看全部，数量不在这里写死）。
  第 16 轮补齐：`set -x` 执行跟踪、`trap`（EXIT/INT/TERM/HUP/QUIT/USR1/USR2；
  信号处理器只置标志，trap 命令在命令之间的安全点执行，不在信号上下文跑脚本）、
  here-doc `<<`（读真实主体，变量在执行期展开）。
  **here-doc 限制如实标注**：结束符后只能跟换行（管道/分号会明确报错而不是静默吞命令）；
  不支持 `<<-` 去 tab、不支持 `<<'EOF'` 禁止变量展开。
  **未实现如实标注**：完整 POSIX 兼容。
  与终端是两条并行通道：要 `apk add` 那种生态用终端，跑一段 shell 逻辑用 `bash`。
- **`ukernel`：用户态「解释器 + 内核」（android-ukernel 融合进 SeltranShell，不是独立工具 / 独立 App）**。
  源码 `app/src/main/cpp/ukernel`；静态 arm64 可执行文件 `jniLibs/arm64-v8a/libukernel.so`
  （`bash scripts/build-ukernel-android.sh` 可重编；`e_type=2` 静态 ET_EXEC，免 root / 免刷机 / 免内核模块）；
  策略与示例随包 `assets/ukernel/{policies,examples}`（24 个策略文件含 `guest_distro.ukp` + 58 个示例，首次用时解到 `filesDir/ukernel`）。
  2026-12-30 主线大升级（`ukernel-complete-noapk_(5).zip`）：54 个 src/.inc（含 `uk_avb.inc`、`uk_apex.inc`、`uk_vintf.inc`、`uk_ota.inc`、`uk_input.inc`、`uk_identity_attestation.inc`、`uk_selinux_api*.inc`、`uk_gpu_render.*`、`uk_rootfs_boot.inc`、`ukernel_api.exports.map` 等），x86-64 翻译 / vgpu / GPU ABI2 / persist overlay / 完整 `uk_sock.inc` / SELinux 专线，动态 memfs 256MiB~1GiB（1GiB 虚拟预留、物理页惰性分配），补 `--dump-ksp`/`--dump-distros` 与 `--distro ubuntu2404` 兼容别名；Seltran 全部独有能力（13 拦截面决策面、best-first 通道仲裁、`--channel-stats`/`--guest-prog`/`--channel-arb-selftest`/`--dump-ksp`、ubuntu2404 画像、execve 宿主回映射、terminal uksh 回退、ELF 139 诊断）逐项移植并接入三处入口。
  两套解释器：`.ukl` 字节码 VM / 标准 AArch64 (A64) 机器码解释器（真实 32 位编码、反汇编、raw 镜像、ELF64 加载）；
  用户态内核：Linux arm64 asm-generic syscall 子集（74 个）+ capability/setuid/capget 权限直通 + memfs + 进程上下文；
  Seccomp：真 Linux 6.6 主线源码锚定的 cBPF 过滤器引擎（动作码 0x7FFF0000=ALLOW / 0x00030000=TRAP，
  arm64_app/app_zygote/system 三类过滤器代际，先于 syscall 分派与 AVC 执行），`--seccomp app|system|none` 启分代门禁；
  root 直通：`--root` 给 uid=0 + 全 41 位 capability 绕过 Linux DAC，但 SELinux AVC 在 root 下仍生效；
  SELinux：UKP 策略加载、属性展开、条件布尔、AVC allow/dontaudit/auditallow、neverallow 校验、
  enforcing/permissive、`type=1400` 审计；Android 8.0(API 26)~17(API 37) 12 代版本画像（含每代 seccomp 拦截数）；私有 syscall 1024..1090。
  真 Linux 6.6 内核锚定增量：`src/uk_ksp_root.inc` + 三个冻结头（`uk_android_ksp.h`/`uk_linux_distros.h`/`uk_real_seccomp.h`），
  12 代 KSP 快照、root 直通三层判定（DAC uid0+caps → MAC SELinux AVC → seccomp 过滤器代际）、
  真实 cBPF 常量/执行器、三套 arm64 发行版画像（Alpine 3.21 / Ubuntu 24.04 / Debian 13），私有 syscall 1081..1090。
  命令：`ukernel profiles` / `ukernel ksp` / `ukernel distro` / `ukernel selftest` / `ukernel examples` / `ukernel policy [API]` /
  `ukernel seccomp [API]` / `ukernel cap` /
  `ukernel run [--api N] [--permissive] [--root-direct] [--distro alpine|ubuntu2404|debian13] [--seccomp app|system|none] [--arm64 [--arm64-dis|--arm64-trace|--arm64-emit f|--arm64-bin --arm64-entry a]] <程序>`
  （兼容旧开关 `--root` / `--seccomp-auto` / `--seccomp-trace` / `--seccomp <f.bpf>`；诊断开关 `--dump-distros` / `--dump-ksp` / `--ksp-selftest` / `--real-seccomp-selftest`；示例 `linux_distro.ukl` / `real_seccomp.ukl` / `root_direct.ukl`）。
  （`ukernel <程序>` 等价 `run`；示例名可省略 `examples/` 与 `.ukl/.s` 后缀）。
  **完整安卓对齐能力面（只读校验/解析/模型，三处入口 SeltranShell / Ubuntu / 终端对等，退出码 0 ok / 2 格式 / 3 不一致 / 4 缺失）**：
  `ukernel avb [info|verify] <镜像> [分区...]`（AVB 2.0 vbmeta 头/描述符/RSA 验签）、`ukernel apex [info|verify] <.apex>`（APEX 四件套 + payload AVB + pubkey 绑定）、
  `ukernel vintf [info|check] <manifest> [matrix]`（VINTF HAL 清单/兼容性）、`ukernel ota <脚本>`（OTA A/B 状态机）、`ukernel input <脚本>`（InputFlinger 派发）、
  `ukernel module <模块> [cert=.. chain=.. crl=.. ocsp=.. policy=..]`（内核模块签名验真）、`ukernel identity selftest|verify|keystore`（身份请求证明 X.509 P-256 自有测试根 + 密钥库，恒 `SOFTWARE(0)` 不伪造 TEE）、
  `ukernel selinux-api <op>`（libselinux 形 API + 策略请求，只放行）、`ukernel gpu-displays`（双显示）、`ukernel avc-stats`（AVC 缓存命中统计）、`ukernel exec-surface machine|distro`（执行面切换）、`ukernel boot [check|doctor|status|init]`（公共 rootfs-boot 引导链）。
  **`ukernel exec` 完整 shell 执行器**：`ukernel exec '<shell 脚本>'` / `ukernel exec -f <脚本文件>` 走 anbash
  （cwd 固定到终端 `/workspace` 宿主目录，注入 `UKERNEL_HOME`/`UKERNEL_EXAMPLES`/`UKERNEL_POLICIES`/`WORKSPACE`），
  支持 `2>&1` / 管道 / for 循环 / 批量回归 / 退出码统计 / 工具链组合；脚本里可直接调 `ukernel run` 与全部 SeltranShell 命令。
  `run` 与 `exec` 都认终端 `/workspace`、`/sdcard`、`/mnt/ext` 等 guest 路径（由 `UkernelRunner.mapGuestPath` 映射到宿主），
  `--arm64-emit /workspace/out.bin` 导出的镜像终端立刻可见 —— `/workspace` 是两端的文件交汇点。
  **`ukernel dev`：AI 持续开发 AArch64 机器码工作台**（项目落 `/workspace/a64/<名>/`，与终端同源）：
  `init → write --b64 → build → cycle(--expect/--exit 一键 build+run+断言给诊断) → install` 闭环，
  可跨对话反复迭代，产物经 `install <名> <别名>` 注册成常驻命令别名。
  **`ukernel forge`：AI 自主开发 ukernel 本身**（五子系统：AArch64 汇编/解释器、Linux arm64 syscall ABI、
  AVC 模拟引擎、SELinux 策略与 12 代画像、真 Linux 6.6 锚定/KSP/root 直通/发行版画像）：完整源码随包 `assets/ukernel-src/`（解到 `/workspace/ukernel-src/`），
  产物落 `/workspace/ukernel-out/`；闭环 `env → audit(四维缺口/bug + 真机内核对照) → get/patch(--b64 写回，自动备份可 revert/diff)
  → build(终端 Alpine 原生 gcc -static 编译，验 ELF64 AArch64 + selftest) → test(精简回归) → deploy(全绿才激活+产出可固化 libukernel.so)
  → exec(真 Linux 内核直跑新引擎)`。利用 arm64-v8a 天然环境与真 Linux 内核（终端 proot `--bind=/proc --bind=/sys`，
  `apk add gcc musl-dev python3 binutils` 后原生编译），缺什么自行补齐、有 bug 自行修复并投入使用；
  协议与判据见 `assets/ukernel-src/forge/PROTOCOL.md`。实证：`lseek`(syscall 62) 由 `forge audit` 发现缺口后补齐，
  示例 `examples/lseek_demo.ukl` 验证 SEEK_SET/CUR/END 与 `-EINVAL`/`-EBADF`；
  2026-12-28 并入「真 Linux 6.6 内核锚定」分支增量（34 个新资产文件 + `uk_ksp_root.inc` 无冲突移植），
  `forge quick-test` 19/19 全绿、`--selftest` 0 失败（含 9 项 cBPF/root/AVC 内建断言）、主线回归 791/9（9 项均为环境缺失、零退化）。
  `ensureSource` 按 assets 内容 CRC32 指纹打戳（非安装时间），覆盖安装/同版本重签时 workspace 源码快照强制重释放，杜绝 forge 静默回退。
  **可用 targets**：`android-26` / `android-37` 等 AOSP 目标，以及 `ubuntu2404` / `debian13` 等发行版目标；`forge` 会自动补齐缺失的 syscall 并编译验证，全程不依赖真机 root。
- **`uid0`：无 root 真机「以 UID0 执行」的分层方法矩阵**（SeltranShell 一等公民，不写死单一路径）：
  先 `uid0` / `uid0 status` 逐层真值探测当前设备哪几层可用，再按目标选层 ——
  L0 真机内核 uid=0（仅设备已 root/su 经 exec 可达，无 root 拿不到，是内核 + SELinux 硬边界）、
  L1 shell(2000)（Shizuku / 无线ADB / USB ADB，非 uid0 但能 pm grant / 动系统，多数「以为要 root」的事这条就够）、
  L2 真机 Linux 内核 + proot -0 虚拟 UID0（终端 Alpine guest 内 `id -u`=0，可 `apk add` / 改 guest 文件系统，跑在真机内核上但真机进程仍是 App uid）、
  L3 ukernel guest UID0（`--root` / `--root-direct`，uid0 + 41 caps + SELinux AVC 三层判定，纯用户态仿真）。
  `uid0 run <命令>` 自动选最高可用 UID0 层并回显实际身份与边界，`uid0 proot <命令>` 明确走 L2，
  `uid0 ukernel [选项] <程序>` 明确走 L3，`uid0 method` 看方法矩阵、`uid0 boundary` 看边界；终端里 `uid0` 经 sel 桥转发。
  **结论口径**：无 root 时拿不到真机内核 root，别把 proot -0 / ukernel 仿真说成「真机已 root」。
  **边界**：ukernel 不读真机 `/sys/fs/selinux/policy`，回答的是「按该代画像 + 策略，这条访问会不会被拦 / 这个 syscall 返回什么 errno」；
  查真机当前状态仍用 `sysprop` / `dumpsys` / `service` 等命令。
  **终端同样内置**：`TtyBridge.prepareGuestRootfs()` 调 `UkernelRunner.installIntoGuest()` 把同一二进制装进 guest
  `/usr/local/share/ukernel/{bin,policies,examples}`，`/usr/local/bin/ukernel` 包装脚本自动补 `--policy`、
  并同样支持 `exec`（走 `/bin/bash -c`）；anbash 里找不到的命令经引擎桥转发，也会命中 `ukernel`。
  🔴 运行时要求 Android 9+：bionic 的 `glob(3)` 是 `__INTRODUCED_IN(28)`，
  目标 android-26/27 编译直接 `glob undeclared`，硬跑到低版本会 `cannot locate symbol`。
- **`ubuntu`：Ubuntu 24.04 LTS 用户空间真执行（含真实 apt/dpkg 包管理）**（SeltranShell 安卓层一等公民，**无 rootfs / 无 proot**）：
  与终端 Alpine（`linux` 工具）和 `ukernel --distro ubuntu2404` 字符串画像都不同 —— 这里**真执行 Ubuntu 官方 arm64 glibc ELF**。
  随包 `assets/ukernel/userspace/ubuntu2404.pkg`（38.51MiB / 112 个官方 arm64 包：由 `scripts/build-ubuntu-package-root.py` 下载官方 noble .deb 并校验 SHA256 解包，
  含 `ld-linux-aarch64.so.1`、`libc.so.6` 2.39、`libstdc++6`、`libapt-pkg6.0t64`、`libgnutls30t64` 等全部运行库，
  `apt`/`apt-get`/`apt-cache`/`apt-config`/`dpkg`/`dpkg-deb`/`dpkg-query`/`gpgv` + `ca-certificates`（含合并 `/etc/ssl/certs/ca-certificates.crt`）
  + `python3` 3.12 / `pip3` / `venv`（含 ssl/sqlite3/zlib/json 等 stdlib）+ coreutils/dash/grep/sed/tar/getent 等，
  `/etc/apt` 配置与 `/var/lib/dpkg/status` 112 包状态库 + `/etc/os-release` + DNS 视图），
  首次用宿主 `libbusybox.so tar` 解到 `filesDir/ukernel/userspace/ubuntu2404/`，由 `libukernel.so` 用户态内核 + AArch64 解释器
  （`--guest-mem-mb 1024` 物理页惰性分配，`--distro ubuntu2404 --rootfs <用户态目录> --arm64`）逐条解释执行真实 glibc 二进制：
  `cat /etc/os-release` = Ubuntu 24.04.5 LTS、`ld-linux --version` = GLIBC 2.39、`uname -r` = 6.8.0-31-generic、`uname -m` = aarch64；
  `dpkg -l` 列出 112 个官方包、`apt --version`/`apt-get --version`/`apt-cache --version`/`dpkg -s apt`/`apt-config dump` 均真跑 exit 0；`python3 -V` = Python 3.12.3、`import json,sqlite3,ssl,zlib,hashlib,urllib.parse` 真跑通（解释器步数上限 2e9）；
  `/bin/sh`(dash) 终端会话支持管道/循环/fork（`seq 1 100 | wc -l`=100）。不需要 root / QEMU / ARM 硬件。
  **网络/DNS**：`uk_net.inc` 把 socket 族 syscall 宿主透传（guest 网络 = 宿主 App 网络，受 INTERNET 权限与 Android SELinux 约束；非阻塞 connect + poll(POLLOUT) + SO_ERROR），
  `injectNetworkViews` 读宿主 `net.dns1..4` 写 `/etc/resolv.conf` + `/etc/hosts` + `/etc/nsswitch.conf`，`getent`/`getaddrinfo` 真解析；非 guest 独立协议栈。
  实现 `data/UbuntuUserspace.kt` + `shell/kit/engine/CmdUbuntu.java`；命令：`ubuntu run <程序> [参数]`、`ubuntu sh '<脚本>'`、`ubuntu status`、`ubuntu reset`（`ubuntu doctor` 仅作环境诊断，不作为玩法入口）。
  **两套 rootfs 各自独立、互不劫持**：默认私有 Ubuntu 24.04 rootfs 走 `--rootfs + --guest-prog + --arm64` 直通（不传 `--rootfs-boot`）；公共存储 rootfs（`--rootfs-boot` / `uk_rootfs_boot.inc`，默认 `/storage/emulated/0/ukernel/rootfs`）由 `ubuntu boot [--rootfs DIR] [--init PATH] [--check] [--doctor] [--status]` 显式引导（`--exec-surface distro` 声明执行面），公共 init 缺执行位时明确报错、不擅自改用户文件权限。
  **三通道投递**：root / ADB / Shizuku 特权通道（含 ADB 融合/ADB 模式与 API `exec`）均可直接投递 `ubuntu` 命令，入口识别后路由到 App 进程内 ukernel 真执行（统一分发 `CmdUbuntu.dispatch` ← `UbuntuUserspace.execLine` ← `PrivilegedShell.execTagged`），回显身份 `ukernel`。
  **身份分层**：guest 内 `id=uid0(root)` 是 ukernel 用户态内核模拟的 L3 guest UID0（SELinux allow-only、256MiB~1GiB 动态、可写 guest / 与 /etc，不碰真机 /data、/system），
  宿主真机进程仍是 `u0_a* / u:r:untrusted_app:s0`，无真机 Android root / L0 root，与终端 Alpine proot -0 不同。
  **已知降级**：不含 bash —— 其 glibc 2.39 FORTIFY `__strcpy_chk` 在 A64 解释器下固定 `buffer overflow` 崩溃（exit 134），`/bin/sh` 由 dash 承担；
  apt/dpkg 查询与包管理 ELF 实测 exit 0 跑通。真机 build-1798490138726 复测确认 TCP 透传已通、doctor 13/13、stat/df/du/meminfo SIMD 崩溃修好；后续 build 确认 http 源能下载 256kB InRelease。**APT/venv 根治**：`sources.list` 改 HTTP 避开 A64 解释器下 `/usr/lib/apt/methods/https` 的 gnutls TLS 握手卡点，来源真实性/完整性由 `gpgv` + InRelease 对内置 `ubuntu-keyring-2018-archive.gpg`（871920D1991BC93C）验签保证（host 实测 `Good signature`）；`ensurepip` 加 `--no-compile` 并在解释器 `cmd` 直接传 `-B`（`python3 -m venv` 的 `-Im ensurepip` 隐含 `-E` 会忽略 `PYTHON*`，故必须直传 `-B`），根治标准 venv 逐文件 compileall 写 505 个 `.pyc` 的超时。`UbuntuUserspace.ASSET_VERSION` 2→3 触发已装设备重解新资产。本轮同时：全部 /usr/bin ELF 还原 0755 执行位、生成 112 个 `/var/lib/dpkg/info/<pkg>.list`、排除触发语法错的非必需 apt.conf.d、补 `/etc/mtab`、合并 CA bundle、默认 envp 加 `PAGER=cat`（修 dpkg -l `pager: not found` 回归、doctor 回 14/14）、过滤 ukernel `guest_policy=` 诊断回显防污染 stdout、内置 python3 3.12/pip/venv、解释器步数上限提到 2e9。同时修复主线 `.ukl` 字节码 VM 退出阶段 139 段错误（`uk_kernel k` 改 static，`atexit` 不再解引用悬空栈帧），x86-64 解释器 / 虚拟 GPU / `--cap-info` / `--hw-chan` 等新能力已完整接入 `ukernel` 命令面与 help。  `apt-get update/install` 完整链路仍受 A64 解释器 fork 子进程并发 mm 竞态限制，不碰真机系统状态；门禁见 `scripts/gate-userspace.py`。
- **`bootchain`：Android 12–17 真内核 / bootloader / AVB·模块签名 / AIDL Binder / 完整 root / init-boot 引导 / 分区 / 模块加载 / 构建系统 / SPL 真机执行编排**（SeltranShell 一等公民，与 `ukernel` / `ubuntu` / `secpatch` 并列）。
  经特权通道（root / ADB / Shizuku）在真机**实际执行、原样回显**，执行 + 权限 + 身份/请求/证明 + 读取/写入/删除全能力，不含任何手写画像/推演，无通道明确报错不退化。
  随包 `assets/aosp/` 是真 AOSP 镜像（USTC/tuna）按 android-12..17 真标签逐文件 `git show <commit>:<path>` 精提的 **680 项**源码/工具/身份材料，原样保留、钉版 commit+sha256（`manifest.json`），零手写，覆盖 **Android 12.0.0–17.0.0 七代（API 31–37）** 与 12 类：kernel / avb / binder / aidl / bootloader / root / initboot / partition / build / identity / selinux / bootimg，含完整 root、init-boot 引导、模块加载、构建系统、SELinux 可执行机制，以及 keymaster / security / update_engine / recovery 四仓库真源码，与 `platform/system/tools/mkbootimg` 七代钉版 `bootimg.h`（boot_img_hdr_v0..v4 / vendor_boot_img_hdr_v3/v4）+ mkbootimg/unpack_bootimg/repack_bootimg；另有 `provenance.csv` 承载 77 行钉版来源证明（commit / commit_date / mirror_url / status）；`assets/aosp/official-stack/` 另收 20 项安卓官方启动栈清单/契约/拉取校验工具（14 TSV + 6 SH：66 格操作面、角落符号、跨组件交叉点、证据源、开源面全图、闭源边界、身份命牌→令牌契约、原子表、别名表，纯官方数据/代码、零说明文档）。
  玩法：`bootchain status` 通道与身份自检 → `bootchain probe` 全链真机执行 →
  `bootchain kernel` / `bootloader` / `avb` / `binder [--service X]` / `root` / `initboot` / `partition` / `modules` / `perm` / `identity` / `patches` 分组真机执行 →
  `bootchain read/write/delete <路径>` 真机读写删 → `bootchain assets [API]` 查随包真清单与来源证明（commit+sha256）/ `bootchain assets official [文件名]` 查官方启动栈清单与契约 → `bootchain provenance [版本]` 查钉版来源证明 →
  `bootchain source [API] <文件名|分类>` 回显随包真源码原文（如 `bootchain source 37 su.cpp` / `bootchain source 37 initboot`）→
  `bootchain avbtool <args> [--api 37]` 解包随包真 `avbtool.py` 真机执行 → `bootchain exec '<命令>'` 真机透传。
  权限：本身经 gateway `run`（SHELL_EXEC）调用；真机执行须开特权通道，宿主 App 全部权限（Manifest 普通+特殊）由 `priv grant` 逐条补授，`bootchain perm` 查全貌。
- **`selinux`：Android 12–17 SELinux 可执行机制**（门 + 执行 + 身份 + 请求 + 证明 + 读写删，SeltranShell 一等公民，与 `bootchain` 共用同一特权通道与随包真 AOSP 资产）。
  门 = 特权通道 + 宿主 App 全部权限 + enforcing/AVC 强制门；请求 = `/sys/fs/selinux/access` 真机 AVC 访问向量计算（内核安全服务器真实回答允许/拒绝）；证明 = 真机实测回显 + 随包 **96 项真 SELinux 源码**钉版 commit+sha256（libselinux / checkpolicy / secilc / libsepol / sestatus + 内核 LSM hooks/avc/selinuxfs/policydb/services）。
  玩法：`selinux status` 门状态自检 → `selinux gate [--enforce 0|1|permissive|enforcing]` 权限门与强制门（可真机切换） → `selinux probe` 全链只读探测 →
  `selinux enforce [0|1|permissive|enforcing]` / `context [路径]` / `request <sctx> <tctx> <tclass> <perm>` / `avc` 拒绝审计 / `sepolicy [args]` / `identity` / `perm` 分组真机执行 →
  `selinux read/write/delete <路径>` 真机读写删、`selinux restorecon <路径>` / `chcon <ctx> <路径>` 真机上下文写 →
  `selinux assets [API]` 查真清单与来源证明 → `selinux source [API] <文件名|selinux>` 回显真源码原文（如 `selinux source 37 hooks.c`）→ `selinux exec '<命令>'` 透传。
- **`admit`：Android 12–17 身份命牌本土化 → 身份请求令牌 + 握手协议 + 拒绝诊断 + 放行执行**（SeltranShell 一等公民）。
  锚定 Key Attestation 扩展 `1.3.6.1.4.1.11129.2.1.17`、`KM_ATTESTATION_APPLICATION_ID` ASN.1、`signature2SHA256`、`sec_key_att_app_id_provider`、Binder `getCallingUid`、`/sys/fs/selinux/access`、`property_service` SELinux 门、`su.cpp` uid 白名单。
  玩法：`admit` / `admit status` 看身份状态 → `admit why <命令或权限>` 按真实拒绝层归因并给放行路径 → `admit handshake [new]` 生成一次性 challenge（≤ `kMaxChallengeSizeV2=64`）→ `admit token prove` 用 AndroidKeyStore EC P-256 + `setAttestationChallenge` 生成命牌并签发 ES256 身份请求令牌（IRT）→ `admit token show` / `admit token verify` 类型化校验 → `admit grant <令牌>` 落 uid 白名单 → `admit run <命令>` 按正确通道执行；`admit allow <包名> [--exec]` / `revoke` / `list` / `policy` / `aosp` 补全。无硬件命牌如实标 NONE，不伪造系统签名/SELinux/root。
- **`rompatch`：真机 factory / boot / init_boot / vendor_boot / vbmeta 完整修补引擎**（Android 12–17 全系统通用，含国内 ROM，SeltranShell 一等公民）。
  基本条件 = 特权通道就绪 + bootloader 解锁（`ro.boot.flash.locked=0` / `verifiedbootstate=orange`），不满足如实给拒绝原因与放行路径，不伪造。解析与字节布局锚定随包真 `bootimg.h` v0–v4 + `avbtool.py` + `avb_vbmeta_image.h` + `avb_slot_verify.c` + `bootloader_message.cpp` + `dm-verity-target.c`；通用探测 `/dev/block/by-name/` 与 A/B 槽位，适配 AOSP/Pixel 与国内各 ROM；写前强制备份到 `/data/local/tmp/seltran-rom-backup/` 并留身份记录，随时可还原。
  玩法：`rompatch status` 判基本条件 → `partitions` / `header` / `avb` 探测解析 → `backup pre` → `vbmeta-disable` 按真 flags=3（`HASHTREE_DISABLED|VERIFICATION_DISABLED`）生成无签名 vbmeta 写回放行（零 Python 依赖）→ `boot-patch <boot|init_boot> <rc|prop|文件> <内容>` 解包→注入→重打包→写回（真 unpack/repack_bootimg.py，`avb_slot_verify.c` 见 VERIFICATION_DISABLED 置位跳过 descriptor 校验）→ `verify` / `restore pre`；`factory` 出厂分区读写、`bcb` 写 `/misc` 进 recovery/bootloader、`tools/source/aosp` 查真工具与源码 commit+sha256、`admit` 复用身份/握手闭环、`probe`/`exec` 探环境与透传。
- **`secpatch`：安卓 8–17 公开安全修复对照**（275 CVE / 275 份去重原始补丁 / 五方向，与 ukernel 五能力面一一对应，严格只读、不含 PoC、不改真机系统）。
  随包 `assets/secpatch/index.tsv`（348 行 17 列）+ `checksums.sha256` + `patches/<CVE>.patch`；
  玩法：`secpatch stats` 总览 → `dirs` 五方向×ukernel 对照 → `list --dir X --sev X --month YYYY-MM --limit N` 过滤 →
  `show <CVE>` 元数据 → `get <CVE>` 原始补丁 diff 全文 → `verify [CVE]` SHA-256 完整性校验 → `search <关键词>` → `months` 月份分布；`list` 另支持 `--status/--offset/--cve`。
  与 `bootchain` 配合：`bootchain` 取真机实测与随包真源码，`secpatch` 查补丁对照。
- **`rga`：按功能反查入口（不要求记得命令叫什么）**。
  一百多条命令、十几万行索引，靠 `help` 翻全表或凭记忆猜都不成立 —— 猜错就是一轮白跑的工具调用。
  `rga 短信` 一次给出命令表、系统提示词口径、权限面归因里的相关行，按相关度排序；
  `rga --src list` 看全部语料源（cmd / prompt / api / limits / tiers / bash / meta / history / path），
  `rga --path <目录> <词>` 递归 grep 文件（跳二进制与依赖目录，读不了的文件会如实报出来），
  另有 `--re` 正则、`--case` 区分大小写、`--ctx` 上下文、`--flat` 平铺给管道。
  **与 `find` 的分工**：rga 找「文本/描述」，find 找「数据」（服务名 / AIDL 方法名 / 常量名 / 属性名 / 包名）。
  系统提示词已写明「记不清命令先 rga、不要猜」，未知命令的报错也直接给出这条入口。
  语料由各事实的持有者注册进 `Shell.DocSource` —— rga 只做打分与排版，不复制任何事实。
  anbash 里也有同名的 `rga` 内建（索引表 + 文件检索），两端重叠部分的命中集合由对照脚本守住。
- **`plugin`：两类插件，两条通道（不混）**。APK 插件由 manifest 的 `com.seltran.plugin`
  认领，`plugin list [--tools]` 看身份/工具表、`plugin call <包名> <工具> '<argsJson>'` 直调
  能力 Provider、`plugin on/off` 改的是设置页同一份开关。同签名官方插件走另一条路：
  `plugin official probe <apk>` 先按签名+入口预检，`plugin official install <apk>` 才原子装进私有目录；
  `plugin sig` 看的是那把「钥匙」的指纹。**签名不符不是错误**，probe 标 `legacy` 后改走普通 APK 通道。
- **`screen`：后台虚拟屏（Shower）接进工具循环**。`screen status` 看服务端错误 / displayId /
  画面尺寸，`screen start [宽 高 dpi]` 起服务并建屏，`screen launch <包名>` 在虚拟屏里开 App，
  `screen tap/swipe/key` 注入输入，`screen shot [文件名]` 只截**虚拟屏**画面。
  Shower 的 suspend API 经专用线程 + 限时桥接，Binder IPC 不落在调用线程上。
- **`app`：Seltran 自身也进命令表**。`app info` 读包名/版本/构建戳/签名指纹（与 APK 内核对版本），
  `app sources` / `app tools` 读设置页同款的工具来源与授权状态，
  `app call <工具> '<argsJson>'` 走**同一个** `Tools.execute` 分发入口 —— 明确拒绝 `seltranshell`
  自身，避免工具循环套娃。
- **`web`：浏览器完整自动化**（不是只查状态）。`web example.com` 打开（不像网址就当搜索词），
  `web js` / `web click` / `web type` / `web scroll` / `web text` / `web tab` /
  `web back|forward|reload` / `web links|forms|info` / `web console` / `web net` / `web crawl`。
  **多步优先 `web raw '{"actions":[...]}'`**：整批透传给 `BrowserAutomation`，它每步都会
  resync 当前活动标签的内核（新建/切换标签后旧引擎会失效），单步失败只回 `ok:false`，
  不会废掉整批。返回是 JSON；截图 base64 在 shell 输出里省略（灌满上下文），
  要真图用对话里的 browser 工具走图片通道。
- **`hub`：全子系统接线 + 所有工具调用统一入口**。直接敲 `hub` 出目录，
  `hub browser` 看内置浏览器标签/当前地址，`hub box` 看脚本匣运行时，`hub flow` 工作流
  （`run/export`），`hub task` 定时任务，`hub adb` 提权通道，`hub mcp` MCP 连接器，
  `hub skill` 技能，`hub kaleido` 工具包运行时，`hub model` / `hub fmodel` 主模型与功能模型，
  `hub agent` 子代理，`hub domain` 域名与远程连接，`hub proactive` 主动能力，
  `hub voice say` 语音（悬浮宠物共用 TTS），`hub soul` 灵魂注入状态，`hub tools` 全部工具来源。
  **所有工具调用统一走 `app call <工具名> '<argsJson>'`** —— 与对话里同一个 `Tools.execute` 分发入口；
  明确拒绝 `app call seltranshell` 自身以避免工具循环套娃。
  🔴 密钥红线：`apiKey`、MCP 鉴权头、OAuth 令牌**只报是否已配置，绝不回显** —— 终端输出会进会话历史。
  已有独立命令的（screen / plugin / app / perm / bash / rga）不在 hub 里重做，help 里互相指路。
- **`capability` 之外的判定面**：`api limits [面] [--tier T1..T6]` 把 45 个权限面
  按六层归因（T1 自身命令面缺口 / T2 protectionLevel / T3 OPSTR 不在 SDK 签名 /
  T4 binder_uid / T5 平台行为限制 / T6 Mainline 在 base 之外）——
  「限制太多」到底是哪一层造成的，这里给的是可核对的分层结论，不是印象。
- **子命令补齐**：`wallpaper set/live/id`（壁纸写入与动态壁纸）、`audio devices/focus/mode/props`
  （音频设备/焦点/模式/底层采样率）、`pkginfo extract`（直接拷 base.apk）、
  `alarm exact`（精确闹钟授权判定 —— 被撤权时 `setExact*` 会**静默降级**，不是报错）、
  `notify channels`（渠道重要性归用户，代码改不动）。
- 命令总数不在这里写死：用 `list` 看实测值。这类计数一旦抄进文档就会跟代码漂移（本项目踩过）。
- 索引与 anbash 都是**可重跑的生成物**：`scripts/build-seltranshell-index.py`（索引）、
  `scripts/build-anbash-android.sh`（原生存壳）、
  `scripts/check-selapi-parity.sh`（C 与 Java 两端 selapi 逐字节对照）、
  `scripts/check-rga-parity.sh`（两端 rga 重叠语料的命中集合对照）、
  `scripts/check-shell-api.sh`（命令声明/注册链静态核对）、
  `scripts/check-anbash-extra.sh`（here-doc / trap 桌面真跑用例）。
  前两个改了就必须重跑；后三个是漂移的拦网 —— 同一份事实写两遍，早晚有一边会忘。
  第三个脚本真抓到过一条：`sign` / `pkginfo` 写好了却没进注册链，AI 一直看不到。
  最近一次核对：`hub` 接线后命令表仍是声明数 == 注册数，没有脱线命令。
- **服务名解析链**：精确 → 忽略大小写 → 20 组别名（如 `battery` → `batteryproperties`）→ 唯一模糊匹配（并列就不猜）→ 提权通道 `dumpsys` 兜底。
- **`perm faces`**：45 面 × 23 权限 × 30 OPSTR 的能力面表，落点对齐本 App 的真实命令；声明状态**运行时从 manifest 读**，未声明的直接标 `DENIED(必然)`。
- **`diag` 只认实测**：写唯一临时键 → 读回比对 → 删除。权限位 GRANTED 但写不进去会显式告警 —— 不拿"有权限"当"能用"。
- **超时按服务名分档**：一般 30s / 重型 90s（`activity` `package` `window` `meminfo`）/ 批量探测 8s；一条卡死不会拖垮整页。
- **`save` 有路径穿越校验**：拒 `/` `\` `..` 与控制字符，再加 canonical 前缀复核。

#### 自定义权限与对外网关

在此之前 SeltranShell 的身份全是借来的。现在系统层面能回答"别的应用能不能用 SeltranShell"：

- 声明 `com.seltran.permission.SHELL`（查状态）与 `com.seltran.permission.SHELL_EXEC`（执行命令），保护级别 `signature|development`。
  - `signature`：同签名（`CN=Seltran`）应用安装即授予。
  - `development`：让 `adb shell pm grant` 可用（纯 `signature` 级 grant 会报 `not a changeable permission type`）。
- 对外入口 `content://com.seltran.shell.gateway`（`ContentProvider.call`，协议 v2）：
  - `ping` / `status`（需 `SHELL`）：握手与通道/权限快照。
  - `exec`（需 `SHELL_EXEC`）：借 root / ADB / Shizuku 特权通道跑真机 shell 命令，且这三条通道都可直接投递 `ubuntu` 命令（入口路由到 App 内 ukernel 真执行，回显身份 `ukernel`，guest uid0 ≠ 真机 root）。
  - `run`（需 `SHELL_EXEC`）：接通 SeltranShell 进程内**全部能力命令**（ukernel / ubuntu / secpatch / bootchain / selinux / admit / rompatch / bash / uid0 / api / sysprop / settings / dumpsys / content / web / hub / app / screen / plugin 等全部能力命令，实测条数用 `list` 看，身份 = 本 App），外部应用由此可调用全部能力面。
  - 不持权者在 AMS 的 IPC 入口就被拒，provider 内再按方法二次校验；接入方式见 `priv custom`（自定义权限与 gateway 接入方法）、宿主 shell 权限见 `shellperm`。
- **没有**给 `MainActivity` 与 `ShowerBinderReceiver` 挂 manifest 权限 —— 挂了就断链（前者要 `startActivity`，后者发送方是不持签名权限的 `app_process` 进程）。

### 3.9 脚本匣 SeltranBox

把「写脚本 → 打包 → 反复运行」搬到手机本地：AI 可以自己写 `.sbox` 脚本包并运行，产物直接回传对话。

- **引擎**：端侧自研无 GC Rust JS 引擎 `seltran-js`（`rust/crates/seltran-js` → `libseltran_js.so`，arena 堆、无 GC/无 ART 堆对象）跑 JavaScript，Jsoup 做 CSS / 结构化抽取。工作流 `EXEC{mode:"js"}` 也走同一引擎（WebView 已移除）。`.sbox` = ZIP（根目录 `manifest.json` + 入口 `main.js`）。
- **JS 引擎历史（Rhino 已整体移除）**：原 `org.mozilla:rhino` 1.7.15 依赖已删除，APK 不再含 Rhino 类；自检改跑 `libseltran_js.so`（`engineProbe` 验证 JNI 回调 + 算术 + JSON，预期 `2:pong:json:6`）。当年 Rhino 的踩坑记录：
  - `1.7.14` 的 `JavaMembers` 在**类初始化阶段**直接引用 `javax.lang.model.SourceVersion`（Java SE 的 `java.compiler`），Android Dex 里没有这个类，且常量池是直接 `Methodref` 不是 `Class.forName` —— `try/catch` 兜不住，一进 `Context.enter()` 就 `NoClassDefFoundError`。
  - `1.7.13` 无该引用，但模板字符串不插值。
  - `1.7.15` 已移除该引用且保留 ES6。升级前先跑 `SeltranBoxRuntime.engineProbe()`。
- **零闸门**：没有域名白名单、robots 检查、配额、脱敏、路径锁、强制签名；全局 API 无条件注入。这是刻意的取舍（本地工具，不代替用户的判断）。
- **动作**：`write / pack / unpack / info / list / run / exec`。
- **全局对象**：`console`、`$sb`、`net`（http/get/post/put/patch/delete/download/check/robots）、`crawler`（fetch/select/selectUrl/extract/links/table/text/regex/crawl/export）、`capture`（start/stop/status/entries/export/clear/har/ca）、`shell.exec`、`files`（read/write/readBinary/writeBinary/list/exists/info/delete/mkdir/join）、`storage`、`app`、`device.info`、`require`。
- **抓包不走 MITM**：脚本自身发出的 HTTPS，响应在 HAR 里就是完整明文（本地代理默认 `127.0.0.1:8899`）。
- **结果两条通道**：入口脚本**最后一个表达式**的值 → `result`；`files.write('x.json', …)`（相对路径落 `out/`）→ `out` 全文回传。
- **契约**：所有 API 返回包封对象（`net.get(u).body`、`files.read(p).text`、`crawler.select(...).result`）；`$sb` 上是方法（`$sb.runId()`），取值版是 `$sb.meta.runId`。

```js
// hello.sbox 的核心逻辑
var r = net.get('https://example.com');
var titles = crawler.select(r.body, 'h1').result;
files.write('titles.json', JSON.stringify(titles));
titles.length;   // 最后一个表达式 → 回到 result
```

引擎架构、包规范、抓包与爬虫细则见 [`seltranbox/docs/`](seltranbox/docs/)，PC 侧运行时与示例包在 `seltranbox/`。

### 3.10 工具包 KaleidoBox

`:kaleidobox` 是一个**端侧工具包运行时**：第三方能力以"包"（manifest + 代码 + 资源）形式安装，在 App 内被加载、被 AI 调用。

- **能力边界靠 `Capability` 声明**，宿主按声明给桥接（`HostBridgeImpl`），不是"加载了就什么都能干"。
- **端侧编译**：`PluginCompiler` + 内置 `d8_dex.jar` / `ecj_dex.jar`，能把 Java 源码在设备上编成 dex 再装进包（ECJ 是 EPL-2.0，因此**跑在独立类加载器**里，避免与 App 自身的类空间纠缠）。
- **UI 也是数据**：`UiNode` + `KaleidoCompose` 把包声明的界面渲染成原生 Compose。
- **生态**：`PackageRegistry` 管安装源（目录 / ZIP），`DependencyResolver` 解依赖，`McpBridge` 可把 MCP 工具包装成包内工具，`HookMatrix` 管生命周期钩子。
- **AI 入口**：单工具 `kaleidobox`，动作 `list / install / info / call / remove / scaffold / inspect / catalog`（看目录 → 装包 → 看单元 → 调用，一次调用链完成）。
- **示例包**：`ApkToolToolkit`（APK 检查）、`WorldBookToolkit` / `LorebookEngine`（世界书 / 设定集）等。

### 3.11 自动化：定时任务与工作流

- **定时任务**：`once` / `recurring`（RFC5545 RRULE）/ 结束日期 / 目标会话 / 到点让 AI 真执行（不是只发一条静态通知）。账号侧落 `AutomationTaskStore`，系统侧用 `AlarmManager` + `ScheduleReceiver` / `ScheduleBootReceiver`（开机重排）。
- **工作流**：图引擎（`WorkflowEngine`）支持顺序 / 条件 / 多路 / 循环 / 并行 / `onError` 恢复，带变量与运行历史（`RunStore`）。触发器可来自定时、事件钩子或手动。
- **AI 入口**：`schedule_task` 系列 + `wf_*` 系列；界面上有 `ScheduleScreen`（列表/日历）与 `WorkflowScreen` + `NodeEditor`（拖节点）。
- **JS 沙箱**：`auto/JsSandbox.kt` 给节点脚本一个受限执行环境，与脚本匣的"零闸门"是两套语义（这里是流程节点，需要可预期）。

### 3.12 后台虚拟屏

在后台跑一个**独立进程的 Android 界面**，把画面以 H.264 流回传到悬浮窗 —— 用来在切走之后继续操作某个 App。

- 服务端是独立 `app_process` 进程（`assets/seltran-server.dex` + `shower-server.jar` 路径），用 Shizuku 式 binder 回传，**不注册进 ServiceManager**（避免污染系统服务表）。
- 客户端模块 `:showerclient`（自有代码，Apache-2.0）：`ShowerBinderReceiver` 收 binder、`ShowerScreen` 渲染、`SeltranShowerShellRunner` 起进程。
- 前台服务类型：`mediaProjection` + `specialUse`；`VirtualDisplayCompat` 处理各厂商对虚拟屏的差异。
- 工具面：`virtual_screen`（起停/交互）、`virtual_screen_capture`（取帧）。

### 3.13 网络与外联

| 能力 | 实现 |
|---|---|
| MCP 客户端 | `McpManager`：增删改、握手自愈（历史上"连上了但 0 个工具"的连接会自动补拉 `tools/list`）、工具名 `mcp_*` |
| MCP 服务端 | `McpHttpServerService`：把本机工具以 MCP over HTTP 暴露，供桌面端调用 |
| 连接器 | `ConnectorManager` + `assets/connectors/*.json`：声明式 REST 工具（鉴权头、参数映射、结果裁剪），名字 `conn_*` |
| 联网搜索 | `WebSearch.kt` + `SearchSource`：可切换搜索源，结果带来源 |
| 内网穿透 | `NatTraversal`：IPv6 / UPnP-IGD / NAT-PMP，把本机服务暴露到公网 |
| 无线调试 | `AdbDiscovery`（mDNS 自动发现配对/连接端口）+ `AdbManager` / `AdbBootstrap` / `UsbAdbManager` |
| 域名与远程连接 | `DomainManager`：自定义域名、证书（`BrowserCerts`）、访问白名单 |

### 3.14 多媒体、看屏与语音

- **看屏**（`vision/`）：`MediaProjection` 授权 → `ScreenCaptureService` 前台服务 → 单帧截图或连续取帧；`enable_screen_capture` 只负责弹系统授权框，`screen_capture_status` 只读状态，两者都不依赖模型配置（否则"看屏永远开不了"）。
- **视觉理解**：`vision` 工具把图片交给"功能模型"（可与对话模型不同）。
- **生图 / 生视频**：`image_gen` / `video_gen` 走功能模型配置，产物落工作区并可回传对话。
- **语音**（`voicepet/`）：TTS（系统 / 云端多音色，`CloudTtsCatalog` 有音色表）、STT（`SttRecorder` + 语音识别服务）、音频焦点管理（`AudioFocus`）、桌宠悬浮窗（`PetFloat` + `PetPack` 皮肤包，含逐帧 sheet 动画）。
- 语音链路也走 `ToolDispatch` —— 语音里能用工具，和对话框同一份实现。

### 3.15 文档与工作区

- **生成**：`DocumentTools` + Apache POI 写出真正的 `.docx` / `.xlsx`（不是 Markdown 改后缀），生成后作为附件回到对话。
- **预览**：`SeltranDocumentViewer` + `WebViewAssetLoader` 渲染 docx / xlsx / pptx / pdf（内置 mammoth / SheetJS / PDF.js）。
- **工作区**：`WorkspaceManager` 走 SAF，用户选的目录才是可读写范围；文件树、重命名、移动、删除都在 `workspace` 工具里。
- **附件**：`AttachmentStore` + `AttachmentViewer`，图片/文档/音频统一预览。

### 3.16 应用内更新检测

v1.0.0 新增，实现参考 ZorvAI 的 `UpdateManager` 但把它的三个问题都修掉了：

- **结论是类型，不是字符串**：`UpToDate` / `Available` / `NoRelease` / `Failed` 四个互斥状态，界面按类型分支 —— 不再靠 `text.startsWith("...")` 猜相位（旧实现会出现"先显示已是最新、半秒后满屏红字"）。
- **"还没有发布" ≠ "检查失败"**：前者是中性事实（刚重建仓库时就是这种），后者才需要重试；文案与配色都不同，不会把 404 说成"你的网络有问题"。
- **只信可校验的产物**：下载后按 GitHub 资产摘要 `digest: sha256:…` 校验；没有摘要的资产照旧下载但**明确标注"未校验"**，不假装安全。尺寸不符直接删残包（否则会出现"下载完成但装的是上一版"）。
- **不打扰**：不请求统计、不上报安装 ID、不静默检查。只在用户点「检查更新」时发一次 `GET /repos/…/releases/latest`（匿名 60 次/小时/IP，手动点根本用不完）。
- 版本比较是语义化的（`compareVersion`），忽略 `v` 前缀与预发布后缀；`1.9.9 < 1.10.0` 这种位数变化不会判错。

代码：`net/UpdateChecker.kt`（网络 + 解析 + 校验）、`ui/screens/UpdateScreen.kt`（四态界面 + 下载进度 + 交系统安装器）。入口：`设置 › 关于 Seltran › 检查更新`。

---

## 四、技术架构

### 4.1 分层与模块

```
┌──────────────────────────────────────────────────────────────┐
│  UI 层  ui/ (Compose)                                        │
│  ChatScreen · TerminalScreen · SeltranShellScreen ·          │
│  BrowserScreen · SkillsScreen · HooksScreen · UpdateScreen … │
│  components/ Markdown · A2UI 卡片 · MessageBubble · BrandMark │
├──────────────────────────────────────────────────────────────┤
│  状态层  ui/ChatViewModel · core/AppScope · data/Models      │
├──────────────────────────────────────────────────────────────┤
│  能力层（工具实现）                                           │
│  net/ (Tools Phone Media Voice Hook Notify Document Browser  │
│        Automation KaleidoBox SeltranBox Mcp Connector)       │
│  data/ (Soul Memory Skill Plugin Proactive Autonomous …)     │
│  shell/ · seltranbox/ · browser/ · auto/ · vision/ · voicepet/│
├──────────────────────────────────────────────────────────────┤
│  基础设施层                                                   │
│  core/ (AppScope CrashCatcher) · data/ (SettingsStore         │
│  WorkspaceManager CryptoBox AttachmentStore) · lib/          │
├──────────────────────────────────────────────────────────────┤
│  平台层  Android Framework / Binder / JNI (cpp/) / WebView    │
├──────────────────────────────────────────────────────────────┤
│  独立进程  app_process 服务端（虚拟屏）  ·  Linux rootfs(proot) │
└──────────────────────────────────────────────────────────────┘
```

Gradle 三个模块：

| 模块 | 职责 | 许可证 |
|---|---|---|
| `:app` | 应用主体（UI、工具、数据、服务） | GPL-3.0-or-later |
| `:showerclient` | 后台虚拟屏客户端（自有代码，独立可复用） | Apache-2.0 |
| `:kaleidobox` | 工具包运行时（manifest / 引擎 / 端侧编译 / 桥接） | GPL-3.0-or-later |

规模（当前分支）：`:app` 265 个 Kotlin 文件 ≈ 9.35 万行；`:kaleidobox` 39 文件 ≈ 9.7 千行；`:showerclient` 6 文件 ≈ 1.3 千行；另有 Java（`server/` 终端服务、`shell/` 权限网关）、Rust（`rust/crates/pty`、`rust/crates/seltran-pty`）与 C（`cpp/anbash/`）。

### 4.2 一次对话的完整链路

```
用户输入
  → ChatViewModel.send()
      ├─ 拼系统提示词：灵魂分层 + 记忆 + 技能正文（仅此刻注入）
      ├─ ToolCatalog.defs()  聚合来源 → 按用户勾选过滤成白名单
      ├─ ReasoningEngine     按 model/provider 决定思考方言与参数
      └─ OpenAiClient.stream(messages, tools, allowed)
            ⇅ SSE
         模型返回 tool_calls
            → ToolDispatch.execute(name, args)   [Dispatchers.Default]
                 ├─ Tools / PhoneTools / MediaTools / …
                 ├─ HookTools → HookEngine / Autonomous
                 ├─ BrowserTools → BrowserHub → WebView
                 ├─ SeltranBoxTools → JsEngine（libseltran_js.so）
                 ├─ McpManager / ConnectorManager / PluginManager
                 └─ 结果回灌为 tool 角色消息
            → 继续下一轮（直到无 tool_calls）
      ├─ 每轮 persist()：会话落盘，进程被杀也不丢
      └─ 渲染：Markdown / 卡片 / 工具事实条（名称、参数、耗时、结果）
```

### 4.3 进程模型

| 进程 / 组件 | 作用 | 关键点 |
|---|---|---|
| 主进程 | UI + 工具执行 + 网络 | `AppScope` 让长任务脱离 `viewModelScope` |
| `KeepAliveService` | 前台保活 | `specialUse` 类型，通知常驻 |
| `SeltranAccessibilityService` | 读屏、全局动作、前台应用推断 | 用户可随时关；不申请 `PACKAGE_USAGE_STATS` |
| `HookNotificationService` | 通知监听 | `NotificationListenerService`，环形缓冲 300 条 |
| `HookSmsReceiver` / `HookDeviceReceiver` | 短信与设备事件 | 短信校验 `BROADCAST_SMS`；隐式广播动态注册 |
| `ScreenCaptureService` | 看屏 | `mediaProjection` 前台服务 |
| `McpHttpServerService` | MCP 服务端 | 本机 HTTP，不默认对外 |
| `AdbPairingService` | 无线调试配对 | 前台服务持有配对会话 |
| `SeltranReminderActivity` | 提醒全屏页 | 息屏直拉，`USE_FULL_SCREEN_INTENT` |
| `app_process` 服务端 | 后台虚拟屏 | 独立 uid，binder 回传，不进 ServiceManager |

### 4.4 数据层

- **配置**：`SettingsStore`（DataStore Preferences）+ 少量 `SharedPreferences`（钩子规则、功能选择器）。模型配置、功能模型、域名、外观全部走结构化对象，不散落键值。
- **会话**：JSON 落 `filesDir`，`SessionProtocol` 定义消息结构（含工具调用与结果），支持增量写与压缩后重写。
- **附件与工作区**：`AttachmentStore`（私有目录）+ `WorkspaceManager`（SAF 授权目录）。路径一律经 canonical 校验。
- **密钥**：`CryptoBox` 用 Android Keystore 包装本地密钥，API Key 不明文落盘。
- **无数据库**：刻意不引 Room —— 数据量在"几百条会话"级别，JSON + 原子替换（写临时文件再 rename）足够，且便于用户直接备份/查看。

### 4.5 网络层

- `OpenAiClient`：OkHttp + SSE，自定义解析（不依赖 eventsource 库）；负责流式增量、`tool_calls` 分片拼装、400 自愈、取消传播。
- `ReasoningEngine`：方言推断与参数下发，UI 可预览实际 JSON。
- `McpManager` / `ConnectorManager`：两套外部工具来源，统一在 `ToolCatalog` 汇总。
- `NatTraversal` / `DomainManager` / `AdbManager`：把"本机服务可达性"当成一级功能，而不是让用户自己去折腾路由器。
- `UpdateChecker`：独立短超时 OkHttp 实例（connect 10s / read 15s / call 25s）—— 检查更新是"点一下就要有回执"的动作，不能挂在后台转圈。

### 4.6 UI 层

- **配色**：`ui/theme/Theme.kt` —— 单色冷白体系。底 `Paper #ECEDEF` / `Paper2 0xB8E2E7EF`（72% 灰蓝下沉槽）/ `Paper3 0xDBFFFFFF`（86% 白提亮面），字阶深墨四档 `Ink #17191C → Ink4 #9BA1A9`；强调色就是墨色本身（`Accent #17191C`），彩色只出现在 `Ok / Err / Warn` 与三个浅色面（`TintOk / TintErr / TintWarn`）。主窗口与独立 Dialog 的状态栏 / 导航栏统一不透明白 `BAR_WHITE = #FCFCFC`（见 `Glass.kt:applyLightSystemBars`），与玻璃顶缘受光同源，避免 MIUI/HyperOS 状态栏右侧灰圆角底板。
- **材质（全 App 统一液态玻璃，背景与组件同源 AGSL）**：
  - 背景 `ui/theme/Glass.kt:liquidWallpaper()` —— 全屏一整块极浅冷白玻璃（`#FCFCFC → #FAFAFA → #F8F8F8` 线性渐变 + 顶缘受光高光承托深色系统图标 + 左上受光穹顶 / 右下极淡收暗，全程 `drawBehind`）。
  - 组件 `ui/theme/GlassShader.kt:Modifier.glassSurface()` + `res/raw/glass_surface.agsl`（API 33+ AGSL `RuntimeShader`）—— 与 `liquid_wallpaper.agsl` 共享**逐字节一致的 `bgColor()` 屏幕坐标公式**：按组件在窗口中的真实坐标（`uOffset/uScreen`）重算背景，沿圆角矩形 SDF 法线做中心放大 + 边缘向内折射 + 轻微色散 + 内缘厚度暗带 + 左上亮棱，于是每个组件都是"背景这块玻璃上的一处局部透镜隆起"。每个组件各自 `remember` 一个 `RuntimeShader` 实例（uniform 设在实例上，共享会互相覆盖）；SkSL 编译失败自动回退到 `frost()` 奶白半透明玻璃（`GlassLevel` 三档 `Sunken/Standard/Raised` + 柔影 / 顶光幕 / 底回折 / 亮棱 / 暗壁）。改背景公式须同步 `Glass.kt:liquidWallpaper()` 与 `glass_surface.agsl` 两处，否则分层。
  - `frostGrain()` 已为 no-op；`composerFrame()` 给悬浮输入框 0.75dp 中性灰细描边 + 2.5dp 柔影；圆形玻璃钮按压时 `pressable(..., circle = true)` 把压暗层与扫光裁进正圆，消除方形灰底。主布局用 `Box` 叠加：`ChatArea` 铺满，`ComposerBar` 悬浮 `BottomCenter`，框外透到内容区、框内 `0xFFFCFCFC` α=0.87 半透明；对话框顶部 96dp 多段 `BAR_WHITE` 渐变遮罩柔和过渡。
- **手感**：`ui/theme/Feel.kt` —— 所有动效只能从 `Motion` 取值：按下 70ms 到位、松手 `spring(0.72 / 520)`、状态层 55ms 渐入 / 200ms 渐出、指示块 220ms。按压用 `PressLayer` 变暗代替 ripple。
- **形状**：圆角收敛到 12 / 20 / 24dp 等柔圆角，玻璃表面不做硬白描边。
- **组件库**：`components/` 自绘 —— `MessageBubble`、`Markdown`（含代码高亮/表格/公式）、`A2ui`（富卡片）、`ToolFacts`（工具调用事实条）、`SettingsKit`（设置项原子组件）、`MotionKit`（动效）、`ActivityStream`（工具/事件流）、`BrandMark`（品牌标记）、`GlassKit` / `GlassControls`（液态玻璃按钮与圆形图标钮）。
- **导航**：`AppSettingsScreen` 内部维护页面栈（`stack.add("update")`），不引 Navigation 库 —— 设置页层级浅、需要"返回到指定页"（如从更新页跳关于页），手写栈更直观。
- **列表性能**：对话用 `LazyColumn` + 稳定 key（消息 id），流式增量只重绘当前气泡。

### 4.7 关键设计决策与踩过的坑

这些不是"最佳实践摘抄"，是这份代码里真实付过代价的判断：

| 决策 | 原因 |
|---|---|
| 工具注册收口到 `ToolCatalog` | 旧架构"来源 id"与"工具全名"双轨，只选内置工具会导致**整张工具表被清空**；空集合还被 `ifEmpty { null }` 兜底成"全量下发"，把最该报错的状态静默成另一个行为 |
| 工具执行收口到 `ToolDispatch` | 对话框与语音各写一份 if-链，导致"语音里能不能用工具"变成两份实现 |
| 浏览器/脚本匣/工具包只暴露一个工具名 | 十几个动作拆成十几个工具会撑爆 token 与选择器；单工具多动作让模型一次调完 |
| JS 引擎自研 Rust 无 GC（`seltran-js`） | 取代 Rhino（JVM 堆 + ART GC）与工作流 WebView（V8 GC）；见 [3.9](#39-脚本匣-seltranbox)；出包前先跑 `scripts/build-rust-native.sh` 与 `engineProbe()` |
| 主动发言"没有会话就自建" | 旧实现要求已存在会话与人格卡，导致全新安装/清空会话后永远不触发 |
| 长任务不自动续跑 | 进程被杀后重放有副作用的操作（已发出的消息、已提交的表单）比"没做完"更糟 |
| 更新检测把 404 与失败分开 | 仓库刚重建时 404 是正常状态，说成"检查失败请重试"会让用户去查自己的网络 |
| 全 App 统一液态玻璃，背景与组件同源 AGSL | 每张卡片自建一套"半透明白 + 描边"会与背景分层、显"贴片"；正解是 `liquidWallpaper()` 与 `glass_surface.agsl` 共享**同一套屏幕坐标背景公式**，组件沿 SDF 法线折射这块背景，成为"同一块玻璃上的透镜隆起"，不画整圈描边、不白板、无色散乱色。改公式须同步两处 |
| 状态栏 / 通知栏用不透明白 `BAR_WHITE` | 主窗口透明状态栏会触发 MIUI/HyperOS 在右侧图标簇下垫 `#ECEDEF` 灰圆角底板；把 `statusBarColor/navigationBarColor` 设为与玻璃顶缘受光同源的不透明白，通知栏背景连续浅白、深色系统图标清晰可见（通知栏图标属系统，app 不可改） |
| 宿主 exec 的可执行体只放 `nativeLibraryDir` | `targetSdk 34` 的 `untrusted_app` 域受 SELinux W^X 约束，`filesDir`（`app_data_file`）下实体 ELF 一律 `Permission denied`；`prepareGuestRootfs()` 直接执行 `nativeLibraryDir/libbash.so`，`filesDir/usr/bin` 只留跟随到 `apk_data_file` 的软链，proot 侧 `--bind` 该目录 |
| `jniLibs.useLegacyPackaging = true` + `extractNativeLibs` | so 压缩进 APK、安装时解到 lib 目录，换任何设备/安装器都能 `dlopen`；体积大 ~1MB，换稳定性 |
| ABI 只出 `arm64-v8a` | 终端与 PTY 的原生二进制只交叉编译了这一套；多 ABI 会让包体翻倍而跑不起来 |
| 不引 Room / Navigation / DI 框架 | 数据量与页面深度都不需要；少一层抽象，构建更快，排查更直接 |

### 4.8 Seltran视频流看屏工具（连续视频轨，不靠截图/抽帧）

AI 看屏**默认首选**这一层，只有当模型/端点无法消费视频流、权限不够、或工具未被唤醒时才降级到截图（`screenshot` / `virtual_screen_capture` / `vision`）。核心是把屏幕当**连续 H.264 视频轨**实时送出去，全程只搬运编码后的 NALU，不解码成位图、不截图、不抽帧。

```
                         AI 工具 seltran_video_stream
                                    │
                ┌───────────────────┴───────────────────┐
                │                                       │
      main（主屏）                            virtual（独立后台虚拟屏）
  MediaProjection 系统授权                  Shower：app_process(shell uid)
  + MediaCodec.createInputSurface()         createVirtualDisplay(FLAG_OWN_CONTENT_ONLY)
  + createVirtualDisplay(AUTO_MIRROR)       + MediaCodec 硬编 H.264
  → 30fps 级连续 H.264                      → Binder 回传连续 H.264 包（旁路帧监听）
                │                                       │
       StreamRelay + ScreenStreamServer(:8890)   StreamRelay + ScreenStreamServer(:8891)
                └───────────────────┬───────────────────┘
                      GET /h264（chunked Annex-B 裸流）
                      GET /stream.sdp（90kHz H.264 RTP）
                      GET /status（JSON 状态）
                      action=rtp → 主动推 90kHz RTP 到 go2rtc / mediamtx
                                    │
                   go2rtc / mediamtx / live-vlm-webui / 任意 VLM 视频消费端
```

- **两条通道物理隔离**：`main` 与 `virtual` 各有独立 Display、独立 `StreamRelay`、独立本地端口（8890 / 8891），AI 取哪个地址就只看哪块屏，绝不串屏。
- **后台虚拟屏绝不镜像主屏**：Shower 在 shell uid 进程内用 `FLAG_OWN_CONTENT_ONLY` 建屏，AI 应用跑在这块屏上；它的 H.264 连续帧经 `IShowerVideoSink` 回传，通过旁路帧监听（`ShowerController.addFrameListener`，与悬浮窗解码 handler 并存不覆盖）喂进 `virtual` 通道。
- **协议地基**：`AnnexB`（AVCC↔Annex-B / NALU 拆分 / SPS-PPS-IDR 提取 / SPS 宽高解析）、`RtpPacketizer`（RFC 6184 单 NAL / STAP-A / FU-A，90kHz 时钟）、`StreamRelay`（多客户端广播 + 最新关键帧缓存，新端点接入立刻拿到 SPS/PPS/IDR）。
- **断流隔离**：客户端断开只摘掉该 `Subscriber`，不重建编码器与虚拟屏 —— 断流只重启投流通道。
- **单屏事实源（消除双工具抢屏）**：`seltran_video_stream` 与 `virtual_screen` 共用同一块后台虚拟屏（`ShowerController.getDisplayId`）。`start(source=virtual)` 与 `ShowerScreen.create` 都会先复用已存在的同尺寸屏，只在桌面模式开着或尺寸变化时才销毁重建，绝不会把已拉进屏的应用连同旧屏一起销毁（避免流录空屏、两个看屏工具互相顶替）。
- **App 内 AI 直接看画面**：`action=frame` 一条工具即把该通道的实时画面以图片附上并返回连续流健康状态（frames / hasCsd / 帧龄 / URL），零终端、零下载；`/h264` 与 `/stream.sdp` 连续裸流地址是给 go2rtc / mediamtx / live-vlm-webui 等**外部视频消费端**用的。系统提示词明确禁止为看屏去终端 `wget` 拉流、安装 ffmpeg 解码或拼时间序列联系表。
- **视频流 VLM 模型配置**：设置 › 功能模型配置新增「视频流 VLM」项（`SeltranFunctionType.VIDEO_STREAM_VLM`），单独指定消费连续视频轨的 VLM 端点（baseUrl / apiKey / 模型名，如 live-vlm-webui 后端），必须独立配置、不回落主对话模型。`seltran_video_stream(action=feed)` 是该配置的真实消费方：读取该端点并给出把 8891 `/h264` 或 `/stream.sdp` 对接过去的命令，`status/guide` 回显 `vlmConfig`（含是否已配置、端点、模型名）。这条通道是「连续视频轨直喂 AI」的正式落点，与 App 内 `action=frame` 看静态画面分工明确。
- **一等公民**：`seltran_video_stream` 归在 `media` 基础能力组，始终下发；系统提示词明确默认先走它，并写清降级三条件。

### 4.9 对话框思维导图 / 流程图（本地离线渲染，一等公民）

对话里表达结构化关系一律走 ` ```mermaid ` 围栏，客户端**完全离线**渲染，不依赖 CDN、飞行模式照常出图：

```
  AI 输出 ```mermaid                     用户点输入框「导图」按钮
        │                                        │
        │                               DiagramEditorSheet（模板 + 源码编辑 + 实时预览）
        │                                        │ 填入输入框 / 发到对话
        └──────────────────┬─────────────────────┘
                           ▼
                  Markdown.CodeBlock → MermaidCard
                           │  detectDiagramKind（思维导图/流程图/时序图/…）
                           ▼
                  MermaidCanvas（WebViewAssetLoader）
                  https://appassets.androidplatform.net/assets/mermaid_view.html
                  + assets/mermaid.min.js（Mermaid 10.9.1, MIT）
                           │  evaluateJavascript("window.renderSeltran(<JSON quoted>)")
                           │  document.title 回报 H<px> / ERR<msg>，零转义链、不用 addJavascriptInterface
                           ▼
                  SVG 自适应高度 · 源码/图表切换 · 全屏 · 导出 SVG 到 Downloads
```

- **写图**：`DiagramEditorSheet` 提供思维导图（`mindmap`）、流程图（`flowchart TD`）、时序图（`sequenceDiagram`）三套模板，边写边去抖实时预览，可「填入输入框」补充说明或「发到对话」让 AI 接着改。
- **渲染**：`MermaidCard` 统一承接 AI 输出与用户写图，按首行图型自动识别中文标签；中文裸标签自动补引号重试一次，避免 `Parse error`。
- **离线底座**：与 `SeltranDocumentViewer` 共用 `WebViewAssetLoader`，`assets/mermaid.min.js` 经 `https://appassets.androidplatform.net/assets/` 同源加载——许可页「本地渲染不走网络」至此名副其实（旧版走 `cdn.jsdelivr.net` 已删除）。
- **一等公民**：系统提示词明确「思维导图/流程图等任何图一律用 ` ```mermaid `、结构化关系优先出图」，并写清 `mindmap` / `flowchart` / `sequenceDiagram` 语法与中文标签加引号规则。

### 4.10 模型能力自助 Broker（拉自己的全部模型 + 自定义端点/参数）

AI 需要某个模型能力却没有对应固定工具、或固定工具的参数/端点不支持时，不再退回「去设置里配」或去终端瞎试，而是用两个一等公民工具自助完成：

```
  my_models(action=list)                    model_call(target=..., path=..., body={...})
  盘点本机全部已配置模型                      用已配模型或完全自定义端点/参数直接发请求
        │                                            │
        ├─ 主模型 / 已保存档案                        ├─ target 解析 base_url/api_key/model
        ├─ 功能模型配置 14 项（含 extraParams）        ├─ 或完全自定义 base_url/path/api_key/model/method/headers/body
        ├─ STT / TTS / 声音克隆                       ├─ body 任意 JSON，可写固定工具没暴露的参数
        └─ 用户自建服务商                            ├─ 返回文本 / 图片（附图给模型）/ 音频（存工作区）
        │  API Key 一律脱敏、带 target 标识           └─ save_as=<功能枚举> 持久化绑定供固定工具复用
        └──────────────────────┬─────────────────────┘
                               ▼
                  ModelBrokerTools（com.seltran.net）
```

- **全覆盖**：`my_models` 一次盘点主模型、已保存档案、14 项功能模型绑定（视觉/生图/生视频/翻译/视频流 VLM…）、语音识别 STT、语音合成 TTS、声音克隆、自建服务商；每条给出**真实生效**的端点与 `target` 标识，API Key 只回 `keySet` + 脱敏片段，绝不进对话上下文。
- **自定义参数**：功能绑定 `SeltranFunctionModelBinding.extraParams`（JSON 对象）在设置页「自定义…」与 `model_call(save_as=...)` 两处可写；`MediaApi.postJson` 统一合并进请求体（extra 覆盖同名键、可加任意新键），固定工具 `image_gen`/`video_gen`/`vision`/`translate` 自动生效，无需改代码。
- **自定义端点**：`model_call` 支持任意 OpenAI 兼容路径（`/chat/completions`、`/images/generations`、`/videos`、`/audio/speech`、`/audio/transcriptions`…）或自定义路径/完整 URL，路径缺省时按 target 功能推断；`save_as` 白名单只接受 `SeltranFunctionType`，不写任意配置键。
- **一等公民**：系统提示词明确「固定工具参数/端点不够时先 `my_models` 盘点、再 `model_call` 调用，严禁终端 wget/curl 或装第三方 CLI」；工具归 `media` 基础组始终下发，设置页「工具目录」单列「模型能力」分组。

---

## 五、目录结构

```
app/src/main/java/com/seltran/
├── MainActivity.kt              入口（Compose 单 Activity）
├── core/                        基础设施：AppScope（进程级协程）、CrashCatcher、model/、network/
├── data/                        领域数据：Models、SettingsStore、Soul、SoulEvolution、SoulIncubator、
│                                MemoryBridge、UserProfile、SkillManager、PluginManager、Autonomous、
│                                Proactive、ProactiveAlarm、ReasoningEngine、WorkspaceManager、CryptoBox、
│                                AttachmentStore、SubAgent、A2uiParser、UiCard、LinuxBridge/TtyBridge
├── net/                         模型与工具：OpenAiClient、ToolCatalog、ToolDispatch、Tools、PhoneTools、
│                                MediaTools、VoiceTools、HookTools、NotifyTools、DocumentTools、
│                                BrowserTools、AutomationTools、KaleidoBoxTools、SeltranBoxTools、
│                                McpManager、ConnectorManager、Adb*、Shizuku*/RootBridge、NatTraversal、
│                                DomainManager、WebSearch、UpdateChecker
├── hooks/                       事件钩子：HookRule（模型）、HookStore、HookEngine（唯一入口）、HookListeners
├── browser/                     内置浏览器：BrowserCore/BrowserScreen/ChromiumEngine、BrowserDevTools、
│                                BrowserDevPanel、BrowserCrawler、BrowserNet、BrowserCerts、BrowserFloat
├── auto/                        自动化：schedule/（定时）、wf/（工作流引擎/触发器/运行历史）、ui/、JsSandbox
├── shell/                       SeltranShell：kit/SeltranShellEngine（融合 ADB shell 入口 + 系统提示词能力段）、
│                                kit/engine/（Shell、CliComplete、CmdsCli、CmdsUkernel、CmdPriv…）、
│                                ShellPrivilege、ShellPermission、Gateway
├── seltranbox/                  脚本匣端侧：SeltranBoxRuntime、SeltranBoxNet、SeltranBoxCapture、JsEngine
├── vision/                      看屏：MediaProjectionRequester、ScreenCaptureService/Controller/Host
├── voicepet/                    语音与桌宠：core/（TTS/STT/音频焦点/皮肤包）、service/、ui/
├── shower/                      后台虚拟屏客户端接入
├── kaleido/                     工具包引导与界面
├── service/                     前台保活、MCP 服务端、无线调试配对、无障碍、开机自启
├── permission/                  运行时权限申请页与自定义权限声明
├── server/                      Java：终端服务端（PTY / ELF / 类目标解析）
├── ui/                          Compose：screens/（30+ 屏）、components/、theme/（Theme、Glass、GlassShader、Feel）
└── lib/                         通用工具与自绘控件

app/src/main/cpp/                anbash（C11 自研 shell 源码与测试）、ukernel（用户态解释器+内核，纯标准 C99）
app/src/main/jniLibs/arm64-v8a/  libanbash.so / libukernel.so（原创）；libpty.so / libseltran_pty.so / libseltran_js.so（Rust 原创）；
                                 libbash.so（GNU bash 5.2.37）/ libbusybox.so / libproot.so / libloader.so / libc++_shared.so 等（第三方）
app/src/main/res/raw/            glass_surface.agsl、liquid_wallpaper.agsl（全 App 统一液态玻璃着色器）
rust/                            Rust 原生库/工具（无 GC）：crates/pty（libpty.so）、crates/seltran-pty（libseltran_pty.so，JNI + 纯 C ABI）、
                                 crates/seltran-js（libseltran_js.so，无 GC arena JS 引擎）、crates/vmfb、crates/seltranbox-runtime（PC 宿主）
app/src/main/assets/             Alpine rootfs、linux_env、ukernel（24 个策略文件 + 58 示例）、seltranshell/api.idx、
                                 docs（离线文档 5.8M）、pets（桌宠素材 23M）、connectors（连接器清单）、mermaid.min.js、seltran-server.dex
app/src/main/res/                自适应图标（前景/背景/monochrome）、字体 Noto Sans SC、xml 配置

showerclient/                    后台虚拟屏客户端模块（Apache-2.0）
kaleidobox/                      工具包运行时：core/（引擎/manifest/registry/security）、android/（桥接/端侧编译）、
                                 samples/（示例包）、libs/（d8_dex.jar、ecj_dex.jar）
seltranbox/                      脚本匣：docs/（6 篇引擎文档）、示例 .sbox 包、启动脚本（PC 运行时在 rust/crates/seltranbox-runtime）
docs/releases/                   逐版本发布说明
scripts/                         图标生成（make_icons.py + 源图）、用户空间门禁脚本
LICENSES/                        第三方许可证全文
```

---

## 六、权限清单

Seltran 申请的权限很宽，但**每一条都对应一个具体功能，且都不影响普通对话**。按风险分三档：

**① 常规（安装即得）**
`INTERNET` `ACCESS_NETWORK_STATE` `ACCESS_WIFI_STATE` `CHANGE_WIFI_STATE` `CHANGE_WIFI_MULTICAST_STATE` `VIBRATE` `WAKE_LOCK` `RECEIVE_BOOT_COMPLETED` `POST_NOTIFICATIONS` `FOREGROUND_SERVICE`（及 `_DATA_SYNC` `_SPECIAL_USE` `_MEDIA_PROJECTION` `_MICROPHONE` `_LOCATION` `_CONNECTED_DEVICE` 子类型）`QUERY_ALL_PACKAGES` `SCHEDULE_EXACT_ALARM` `USE_FULL_SCREEN_INTENT` `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` `REQUEST_INSTALL_PACKAGES`（装插件 APK）`NFC` `BLUETOOTH*`

**② 运行时授权（用户点同意才生效）**
`CAMERA` `RECORD_AUDIO` `READ_CONTACTS` `WRITE_CONTACTS` `READ_SMS` `RECEIVE_SMS` `SEND_SMS` `RECEIVE_MMS` `READ_CALL_LOG` `WRITE_CALL_LOG` `CALL_PHONE` `READ_PHONE_STATE` `READ_PHONE_NUMBERS` `READ_CALENDAR` `WRITE_CALENDAR` `ACCESS_FINE_LOCATION` `ACCESS_COARSE_LOCATION` `ACCESS_BACKGROUND_LOCATION` `ACCESS_MEDIA_LOCATION` `ACTIVITY_RECOGNITION` `BODY_SENSORS` `READ_MEDIA_IMAGES` `READ_MEDIA_VIDEO` `READ_MEDIA_AUDIO` `MANAGE_EXTERNAL_STORAGE` `SYSTEM_ALERT_WINDOW`（悬浮窗）`PACKAGE_USAGE_STATS`（需在系统设置里单独开）

**③ 特权（manifest 声明，实际靠提权通道或 Shizuku 授予）**
`WRITE_SECURE_SETTINGS` `WRITE_SETTINGS` `READ_LOGS` `DUMP` `INJECT_EVENTS` `FORCE_STOP_PACKAGES` `KILL_BACKGROUND_PROCESSES` `CHANGE_COMPONENT_ENABLED_STATE` `GRANT_RUNTIME_PERMISSIONS` `REVOKE_RUNTIME_PERMISSIONS` `INSTALL_PACKAGES` `CLEAR_APP_USER_DATA` `READ_PRIVILEGED_PHONE_STATE` `MODIFY_PHONE_STATE` `DEVICE_POWER` `REBOOT` `MANAGE_USERS` `ACCESS_SUPERUSER` `STATUS_BAR_SERVICE` `SET_PROCESS_LIMIT` `CHANGE_DISPLAY_SIZE` `CHANGE_DISPLAY_DENSITY` `CONTROL_DISPLAY_BRIGHTNESS` `MODIFY_DAY_NIGHT_MODE` `DISABLE_STATUS_BAR` `DELETE_CACHE_FILES` `ACCESS_NOTIFICATION_POLICY`

提权通道**任选其一**，不需要同时开：

| 通道 | 身份 | 特点 |
|---|---|---|
| 常驻特权服务 | shell(2000) | 无线调试配对后固化，关 Wi-Fi / 关无线调试仍有效，直到手机重启 |
| Shizuku | shell(2000) | AIDL 用户服务优先，`newProcess` 兜底 |
| Root | root(0) | 打开 App 自动固化，不用配对 |
| 无线 ADB | shell(2000) | mDNS 自动发现配对/连接端口 |
| USB ADB | shell(2000) | 数据线直连 |

`exec` 会如实回报"这条命令是以 shell 还是 root 身份跑成的" —— 同一个 `rm` 在 uid 2000 与 uid 0 下结果可能不同，谎报身份会让人误判权限边界。

---

## 七、构建

```bash
# 发布包（必须带 BUILD_COMMIT，包内指纹与远端 commit 一一对应）
./gradlew :app:assembleRelease -PBUILD_COMMIT=$(git rev-parse --short HEAD)
# 产物：app/build/outputs/apk/release/app-release.apk

# 开发包
./gradlew :app:assembleDebug
```

| 项 | 值 |
|---|---|
| JDK | 17 |
| Gradle | 8.13（仓库带 wrapper，无需本机安装） |
| Android SDK | compileSdk / targetSdk 34，minSdk 26 |
| Rust / NDK | `rust/`（Rust 2024，stable 1.101，jni 0.22.5，libc 0.2.192，regex 1.13.2）构建 `libpty.so` / `libseltran_pty.so` / `libseltran_js.so`（`scripts/build-rust-native.sh`，Gradle `preBuild` 自动调用）；`crates/vmfb` 重写原 Go 版 `tools/vmfb`（静态 aarch64-musl，无 GC）；NDK clang 编 aarch64-linux-android26 原生库 |
| 原生重编脚本 | 改 C/汇编源码后打包前必跑对应脚本，否则 gradle 只打包 `jniLibs` 里的旧二进制：`scripts/build-anbash-android.sh`（`libanbash.so`）、`scripts/build-ukernel-android.sh`（`libukernel.so` + 同步 `assets/ukernel`）、`scripts/build-rust-native.sh`（三个 Rust `.so`） |
| ABI | `arm64-v8a` |
| 签名 | `app/seltran-release.keystore`（alias `seltran`，口令见 `app/build.gradle.kts`）—— **fork 请换成自己的** |

注意事项：

- **国内网络**：`settings.gradle.kts` 已把阿里云镜像排在 `google()` / `mavenCentral()` 之前；直连 Maven Central 大概率超时。
- **需要联网**：依赖元数据校验要求在线，`--offline` 会因部分库元数据缺失失败。
- **`-PBUILD_COMMIT` 不传**会退回本地 `git rev-parse`；仅用于开发期，发布包必须传。
- **图标**：`scripts/make_icons.py` 从 `scripts/icon-source.jpg` 生成前景/背景/monochrome 三套密度的 PNG + 自适应 XML；源图固定在仓库内，避免"又拿错图"。
- **单测**：`./gradlew :app:testDebugUnitTest`（纯 JVM 逻辑：参数解析、版本比较、RRULE、A2UI 解析等）。

---

## 八、许可证

本项目**按作用域分模块授权**，不是单一协议：

| 范围 | 许可证 |
|---|---|
| 应用原创代码、构建脚本、技能/连接器数据（含 Rust `rust/crates/**` 与 C `cpp/**`） | **GPL-3.0-or-later**（[LICENSE](LICENSE)） |
| `showerclient/` 后台虚拟屏模块（自有代码） | **Apache-2.0** |
| 文档 | **CC BY 4.0** |
| 原生库 `jniLibs/arm64-v8a/*.so`（Rust `seltran-js` / `seltran-pty` / `pty`、`anbash`、`ukernel`、`fdosprobe` 为 Seltran 原创，版权与许可归 Seltran；GNU Bash 5.2.37 / BusyBox 1.36.1 / PRoot / talloc / LLVM libc++ 为第三方） | 原创随主体 **GPL-3.0-or-later**；第三方各自原协议（GPL-3.0 / GPL-2.0 / LGPL-3.0 / Apache-2.0 with LLVM Exception / MIT OR Apache-2.0）。`ukernel` 无第三方库链接，仅参考公开规范与事实数据 |
| 内嵌 Linux 运行时（guest bash 5.3.9 / readline / ncurses / Alpine / proot loader） | 各自原协议（GPL-3.0 / GPL-2.0 / MIT / X11） |
| 第三方依赖（AndroidX / Compose / OkHttp / Shizuku / Apache POI / jsoup / Bouncy Castle…） | Apache-2.0 / MIT / Bouncy Castle |
| 内置网页库与字体（PDF.js / Mammoth / SheetJS / Mermaid / R8 / ECJ / Noto Sans SC…） | Apache-2.0 / BSD / **EPL-2.0** / SIL OFL 1.1 |
| 随包真 AOSP 源码与 Android 安全补丁对照（`assets/aosp/` 680 项、7代×11仓库 77 行 provenance、`assets/secpatch/` 275 CVE、`assets/ukernel-src/`；不链接进 dex，供 `bootchain` / `selinux` / `secpatch` 真机执行与源码回显） | **各自原协议**（Apache-2.0 / GPL-2.0 / LGPL-2.1 / BSD-2 / Public Domain；`ukernel-src` 为本项目的 GPL-3.0-or-later），钉版 commit+sha256 见 `assets/aosp/manifest.json` |
| 「Seltran」名称与图标 | **保留商标权，不随代码授权** |

逐项清单与源码获取方式见 **[LICENSE-SCOPE.md](LICENSE-SCOPE.md)**（作用域判定依据）与 **[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)**（组件 × 版本 × 协议 × 获取地址），协议全文在 `LICENSES/`。

> 这两份文件是 **逐项审计的结论**（dex 包名 grep + `:app:dependencies` + assets 版本核对 + `lib/arm64-v8a/*.so` ELF 与符号核对 + `Cargo.lock`），已经落到仓库里。新增依赖时按同一格式补一行即可。

为什么主体选 GPL-3.0：APK 内随包分发 `bash 5.3.9`（guest）与 `libbash.so` 5.2.37（宿主，均 GPL-3.0-or-later）与 PRoot（GPL-2.0+），Apache-2.0 无法覆盖这一事实；而 Apache-2.0 依赖可单向并入 GPLv3，方向成立。

---

## 九、注意与免责

- **SeltranShell / 终端 / 脚本匣是高权限工具**，能力等同于"你这台手机上的 shell"。自定义权限只授予同签名应用；`pm grant` 出去的每一个包，都等于把设备 shell 交出去。
- **AI 会犯错**。工具调用权限越宽，误操作的后果越实在：请先备份，再从低风险能力开始试。
- **自动化与第三方平台规则**：抓包、爬虫、浏览器自动化以你的身份访问第三方服务，目标站点的服务条款与频率限制仍然适用。
- **模拟器**：访问本机 Ollama 用 `http://10.0.2.2:11434/v1`；真机用电脑局域网 IP。
- **Fork 必读**：GPL 允许你改，但「Seltran」名称与图标是保留商标 —— 分发衍生版本请改名换标。
- 应用内图标、配色、命名均为原创设计；第三方服务图标仅用于标识所对接的服务。

---

<sub>最近更新：2026-12-30 · v1.0.4 · 发布说明见 [docs/releases/](docs/releases/)</sub>
