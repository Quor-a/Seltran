# 05 · Android 宿主与端侧集成

## 1. 端侧文件与职责

```
app/src/main/java/com/seltran/
├── seltranbox/
│   ├── JsEngine.kt            JNI → libseltran_js.so（Rust seltran-js 无 GC 引擎）
│   ├── SeltranBoxRuntime.kt   .sbox 打包/解包/执行 + 全局 API 注入 + 包内 require
│   ├── SeltranBoxNet.kt       OkHttp 完整 HTTP + Jsoup 抽取/爬取 + 完整 HAR
│   └── SeltranBoxCapture.kt   本地代理（HTTP 转发 + CONNECT 隧道）+ HAR + 本地 CA
└── net/
    └── SeltranBoxTools.kt     AI 工具门面：单工具 seltranbox，动作走 action
```

依赖（`app/build.gradle.kts`）：

```kotlin
implementation("org.jsoup:jsoup:1.17.2")       // CSS 选择器 / 结构化抽取
implementation("com.squareup.okhttp3:okhttp:4.12.0")  // HTTP / 抓包代理
// JS 引擎：rust/crates/seltran-js → scripts/build-rust-native.sh
//   → app/src/main/jniLibs/arm64-v8a/libseltran_js.so（JNI com.seltran.seltranbox.JsEngine）
// 原 org.mozilla:rhino 与工作流 WebView 均已移除
```

> 选自研 `seltran-js` 而不是 Rhino/WebView：Rhino 值全在 JVM 堆、靠 ART GC 回收，
> WebView 的 V8 同样有 GC；`seltran-js` 把 JS 值放在 Rust arena（下标引用），脚本结束整体释放，
> 没有 GC 标记/清扫，也没有跨 JNI 的 Java 对象图。PC 侧宿主也用同一引擎。

---

## 2. 引擎要点（`JsEngine.kt`）

```kotlin
object JsEngine {
    interface Host {
        fun call(name: String, argsJson: String): String   // __native.call → JSON 字符串
    }

    data class Envelope(
        val ok: Boolean, val hasValue: Boolean, val resultJson: String?,
        val phase: String, val errorType: String, val errorMessage: String,
        val timedOut: Boolean,
    )

    fun run(host: Host, prelude: String, code: String, filename: String, timeoutMs: Long = 0L): Envelope
    fun info(): String
}
```

- **`libseltran_js.so`**（arm64-v8a）由 `scripts/build-rust-native.sh` 从 `rust/crates/seltran-js` 构建，
  每次改引擎源码后必须重跑该脚本，否则 APK 带旧二进制。
- **无 GC**：值用 arena 下标；脚本结束整块释放。
- **协作式超时**：`run()` 在守护线程执行 `nativeRun`，超过 `timeoutMs` 调 `nativeCancel(token)`；
  引擎每 1024 条指令查一次取消标记并返回 Timeout 信封（不抛异常）。
  `timeoutMs <= 0` 表示不限时。
- **没有 ClassShutter / 反射白名单**：JS 可达能力完全由 prelude 注入的全局对象决定。
- 注入的是**一层 JS prelude**：把每个 API 包成对象参数 → `JSON.stringify` → 调
  `__native.call(name, argsJson)` → `JSON.parse` 回来：

```javascript
var __SB = { _c: function (n, a) {
  try { return JSON.parse(__native.call(n, JSON.stringify(a || {}))); }
  catch (e) { return { ok: false, error: { code: 'E_BRIDGE', message: String(e) } }; }
}};
var net = { get: function (u, o) { o = o || {}; o.method = 'GET'; o.url = u;
                                   return __SB._c('net.http', o); } };
```

Kotlin 侧唯一入口：

```kotlin
class Bridge(…) {
    fun call(name: String, argsJson: String): String   // → JSON 字符串
}
```

### require（包内 CommonJS）

```javascript
var __modules = {};
function require(p) {
  if (__modules[p]) return __modules[p].exports;
  var r = __SB._c('module.readText', { path: p });      // 读包内文件
  if (!r || !r.ok) throw new Error('E_MODULE_NOT_FOUND: ' + p);
  var module = { exports: {} };
  __modules[p] = module;
  new Function('module','exports','require','__filename',
               r.text + '\n;return module.exports;')
    (module, module.exports, require, p);
  return module.exports;
}
```

无白名单；端侧**没有** Node 内置模块（`fs` / `http` 不存在，用 `files.*` / `net.*` 代替）。
PC 侧 Rust 宿主同样没有 Node 内置模块。

---

## 3. 端侧目录布局

```
filesDir/seltranbox/
├── packages/<id>/            脚本包源码目录（write 动作落这里）
│   ├── manifest.json
│   └── main.js
├── packages/<id>.sbox        打包产物
├── runs/<timestamp>/
│   ├── pkg/                  解包内容
│   └── out/                  脚本产物（run 返回值里的 out 全文）
├── out/                      工具动作里相对路径的落点
├── capture.har               HAR
└── ca/{ca.pem, ca.key}       本地 CA（capture.ca 生成）
```

`files.*` 与 `files.write` 的路径规则：
- **绝对路径**：原样直达（受 Android 沙箱约束：app 私有目录、`/sdcard` 公共目录）
- **相对路径**：先看包根 `pkg/`，写操作默认落 `runs/<ts>/out/`

---

## 4. 与 PC 侧的差异

| 能力 | PC（Rust 宿主 + seltran-js） | Android（JsEngine + Kotlin Bridge） |
|---|---|---|
| `require` | 仅包内/绝对文件路径，无 Node 内置模块 | **仅包内相对路径** |
| `fs` 原生模块 | 无 → 用 `files.*` | 无 → 用 `files.*` |
| `net.*` / `crawler.*` | `reqwest` + `scraper` | OkHttp + Jsoup（同名同参） |
| `capture.start` | HTTP 转发 + CONNECT 隧道；MITM TLS 终止暂未实现 | HTTP + CONNECT；HTTPS 明文靠脚本自捕获 |
| `shell.exec` | 任意 shell（含 Windows cmd） | `/system/bin/sh`（app 沙箱权限；root 需脚本自己 `su -c`） |
| `ui.*` / `input.*` / `screen.*` | 虚拟实现（原型） | 由 AccessibilityService / MediaProjection 支撑 |
| 超时 | 引擎取消标记 + deadline，`state=FAILED code=124` | 引擎取消标记，返回 `timedOut=true` 信封 |
| 审计日志 | `<work_dir>/runs/<runId>/logs/run.log` | 进程内 `stdout` 返回给调用方 |

---

## 5. 接入 ChengYan 的工具体系

### 5.1 注册（`ToolCatalog`）

```kotlin
val BASE_SOURCES = setOf(
    "builtin","phone","media","plugin","voice","browser","auto","kaleido","scriptbox"
)
```

`defs()` 里聚合：

```kotlin
SeltranBoxTools.definitionsJson().forEach { e ->
    val d = asObj(e) ?: return@forEach
    val n = nameOf(d) ?: return@forEach
    out += Def(n, "scriptbox", d)
}
```

`scriptbox` 进 `BASE_SOURCES` 的理由：脚本包是用户/AI 自己写的，装了就是要跑，
不该在功能选择器里被漏勾。

### 5.2 分发（`ToolDispatch`）

```kotlin
SeltranBoxTools.owns(name) ->
    ToolOutcome(withContext(Dispatchers.IO) { SeltranBoxTools.execute(ctx, name, args) })
```

放 `Dispatchers.IO` 的原因：脚本可能同步做长 HTTP / 慢抓取，跑在 `Default` 也会饿死 CPU 池。

### 5.3 工具定义

`seltranbox` 一个工具，35 个动作，`action` 必填。`description` 里写清了脚本包格式、
全部全局对象、以及每个动作的参数 —— 模型不需要再看外部文档就能用。

---

## 6. 权限与边界

| 需要什么 | 现状 |
|---|---|
| `INTERNET` | 已有（AI 请求必需） |
| 写到 `/sdcard` | 走 app 私有目录无需权限；公共目录受分区存储限制，建议落 `filesDir/seltranbox/out/` |
| 起本地代理监听端口 | 无需权限（仅 127.0.0.1 或需用户点允许的外部绑定） |
| `shell` 高权限 | 无 root 时就是 app uid；要 root 由脚本自己写 `su -c '…'` |
| 抓第三方 App 的 HTTPS 明文 | 端侧不做 TLS 终止；需外部客户端信任 `capture.ca` 导出的 CA 后由其它工具解密 |

---

## 7. 调试

```kotlin
// 端侧跑一段脚本看结果
val out = SeltranBoxTools.execute(ctx, "seltranbox",
    """{"action":"exec","code":"console.log(net.get('https://example.com').status)"}""")
```

或直接问 AI：让模型调 `seltranbox` 的 `status` / `apis` / `list` 动作即可看到引擎状态。
`status.engineProbe` 会跑一次 `libseltran_js.so` 自检（预期 `2:pong:json:6`）。

常见问题：

| 现象 | 原因 |
|---|---|
| `E_ENTRY_MISSING` | `manifest.main` 指向的文件不在包里 |
| `E_MODULE_NOT_FOUND` | `require` 的路径不是包内相对路径（端侧无 Node 模块） |
| 脚本里 `fs is not defined` | 端侧没有 Node `fs`，用 `files.*` |
| `E_BIND` | 端口被占；换端口或 `port:0` 自动选 |
| 结果里 `state=TIMEOUT` / `timedOut=true` | 传了 `timeoutMs` 且脚本没跑完；给 `0` 或调大 |

---

## 8. 端侧验收清单

- [x] `:app:compileReleaseKotlin` 通过
- [x] `seltranbox` 出现在工具表且来源为 `scriptbox`（恒下发）
- [x] `write → pack → run` 全链路（含多文件 + `require`）
- [x] `exec` 直跑一段 JS
- [x] `http` 完整响应（含 `bodyBase64`、`headers`、`history`）
- [x] `crawl` 队列爬取 + 四种导出
- [x] `capture.start/stop/status/entries/export/clear/ca`
- [x] `shell` / `files.*`
- [x] 所有 `net.*` 自动完整落 HAR（不脱敏不截断）
- [x] `JsEngine.engineProbe` 通过（`libseltran_js.so` 已加载）
