# SeltranBox v2.0 · 无限制脚本匣引擎

**自写固定脚本包 → 打包 → 反复运行。附带完整 HTTP / 爬虫 / 抓包 / Shell / 文件能力，全部零闸门。**

系统里的 `seltranbox` 有两份同源实现，脚本包格式与 API 名完全一致，JS 引擎同为自研无 GC
的 arena 解释器 [`seltran-js`](../rust/crates/seltran-js)：

| 形态 | 位置 | 运行方式 | 用途 |
|---|---|---|---|
| PC / 服务端 | `rust/crates/seltranbox-runtime/` | Rust 无 GC 宿主 + `seltran-js`，产出二进制 `seltranbox` | 开发、调试、批量抓取、MCP 工具服务 |
| Android 端 | `app/src/main/java/com/seltran/seltranbox/` + `net/SeltranBoxTools.kt` | JNI → `libseltran_js.so`（同一个 `seltran-js`） | 手机上跑脚本包，注册为 AI 工具 `seltranbox` |

旧的 Python 宿主（`seltranbox/runtime/*.py`）、Node.js 引擎（`runtime/js/*.js`）与
`requirements.txt` 已**全部删除**；PC 侧不再需要 Python、Node.js、pip。

---

## 1. v1.3 → v2.0：删掉的全部「乱七八糟限制」

v1.3 把「给 AI 用的全开放工具箱」做成了层层闸门。v2.0 一条不留：

| v1.3 的限制 | v2.0 |
|---|---|
| `SELTRANBOX_RESTRICTED=1` / `AI_MODE` / 受限模式回退 | **删除**。`openmode::unrestricted()` 恒返回 `true`，不存在可切换模式 |
| `network.allowHosts` 域名白名单 | **删除**。`host_allowed()` 恒 `true`，任意域名/端口 |
| `respectRobots` + 抓到就拒 | **删除**。仍可查看 robots.txt 内容，但不据此拦截 |
| 请求数 / 字节数 / 页数 / 并发 / 节流限额 | **删除**。限额字段仅展示，`maxPages=0` 表示不限 |
| `limits` 正数校验 + `clamp_limits` 夹取 | **删除**。`clamp_limits()` 原样返回 |
| HAR 头脱敏（Authorization/Cookie 打码） | **删除**。`redact_enabled()` 恒 `false`，头与正文完整入库 |
| 响应体预览截断 / 只给 20 条 | **删除**。全量，不截断 |
| 能力表 + 未知能力拒绝 | **删除**。24 项能力恒定全授予 |
| `--allow-net` / `--allow-crawl` / `--allow-mitm` 逐项授权 | **删除**。参数保留只为兼容旧脚本，无任何效果 |
| 文件只能写包内 `out/`（路径锁） | **删除**。绝对路径直接用，任意位置读写 |
| 单文件 2 MiB / 总解压 32 MiB / 512 文件数上限 | **删除**。任意体积、任意数量、任意资源 |
| 强制 `signature.json`，缺了拒跑 | **删除**。签名完全可选，缺失自动生成 digest-only 归档 |
| 模块白名单（只许 `fs/path/http`） | **删除**。`require` 读包内任意文件；但不再有 Node 内置模块 |
| `console` 降级 / timer deny | **删除**。原生 `console` + 全局简写 `log/warn/error` |
| `maxRestarts` 上限 / 生命周期限制 | **删除**。`lifecycle` 仅作声明 |
| Android 侧 `ClassShutter` 白名单 | **删除**。JS 引擎换成无 GC 的 `seltran-js`，无 JVM 反射白名单 |
| Debug 桥强制配对码 | **删除**。`tokenRequired` 默认 `false` |

保留的只有**工程性**能力，不是限制：结构化审计日志、`runId` 贯穿、产物可回读、超时兜底
（防止异常脚本把进程挂死）；生命周期 `hooks.onStop/onError` 会在脚本结束/异常时执行。

---

## 2. 快速开始（PC）

```bash
# 1) 构建二进制（Rust stable；产物 rust/target/release/seltranbox[.exe]）
cd rust
cargo build --release -p seltranbox-runtime
# 或：bash ../scripts/start_ai.sh 首次运行会自动构建

# 2) 自写脚本包
seltranbox new ./myScript --id com.me.spider --name 我的爬虫
#    编辑 myScript/main.js …
seltranbox pack ./myScript -o myScript.sbox
seltranbox verify myScript.sbox
seltranbox run myScript.sbox

# 3) 不建包，直接跑一段 JS
seltranbox exec --code "console.log(net.get('https://example.com').status)"

# 4) 命令行抓取
seltranbox net fetch https://example.com -H "Authorization: Bearer x" --out page.html
seltranbox net crawl https://example.com --depth 2 --max-pages 0 --out rows.jsonl
seltranbox net capture --port 8899 --out capture.har

# 5) 注册成 AI 工具
seltranbox ai tools              # MCP tools/list（55 个）
seltranbox ai schemas            # OpenAI function calling
seltranbox ai serve              # MCP stdio 服务器
seltranbox ai serve-http --bind 0.0.0.0:8765
seltranbox ai call session.info --args '{}'
```

`seltranbox/scripts/start_ai.sh [stdio|http [port]|tools|schemas|info|test]` 是上表 AI 侧的
一键包装：自动找 `rust/target/{release,debug}/seltranbox`，找不到则 `cargo build --release`。
`start_ai.sh test` 跑 `cargo test -p seltranbox-runtime`。

环境变量 `SELTRANBOX_HOME` 可覆盖工作目录；未设置时在仓库内运行落
`seltranbox/.seltranbox/`，仓库外运行落当前目录的 `.seltranbox/`。

---

## 3. 固定脚本包 `.sbox`

一个 `.sbox` 就是 ZIP：

```
myScript.sbox
├── manifest.json          # 唯一必需文件（也可省略，自动生成）
├── main.js                # 入口，manifest.main 指定（默认 main.js）
├── lib/*.js               # require('./lib/util') 可用
├── config/default.json    # $sb.config() 读到的默认配置
└── 任意资源               # 图片、字体、数据、二进制… 无体积/数量上限
```

`manifest.json` 极简校验：**是 JSON 对象 + 入口文件存在**。其余字段全部可选。

```json
{
  "schema": "seltranbox/3",
  "id": "com.me.spider",
  "name": "我的爬虫",
  "version": "1.0.0",
  "engine": { "lang": "javascript", "profile": "es6" },
  "main": "main.js",
  "config": { "defaults": "config/default.json" },
  "network": { "allowHosts": ["*"], "respectRobots": false, "redactHeaders": false }
}
```

签名可选：`--key`（HMAC）或 `--privkey`（Ed25519）。不签也能跑、也能分发。
详见 [docs/01_脚本包规范.md](docs/01_脚本包规范.md)。

---

## 4. 脚本里可用的全局对象（恒定可用）

```javascript
// 日志 + 元信息
console.log('hi')
$sb.unrestricted()      // 恒 true
$sb.manifest(); $sb.config(); $sb.runId(); $sb.runDir(); $sb.granted()

// 完整 HTTP
const r = net.get('https://api.example.com/x', {
  headers: { Authorization: 'Bearer …', Cookie: 'sid=1' },
  params: { page: 1 }, proxy: '127.0.0.1:8899', verifySsl: false, timeoutMs: 0
})
r.status; r.headers; r.body; r.bodyBase64; r.bytes; r.cookies; r.history
net.post(url, body); net.put(); net.patch(); net.delete(url)
net.download(url, 'out/file.bin')

// 完整爬虫
crawler.select(html, 'ul li', { mode: 'text' })
crawler.selectUrl(url, '#title')
crawler.extract(html, { title: { selector: 'h1' }, items: { selector: 'li', multiple: true } })
crawler.links(html, base, { sameHost: true })
crawler.table(html); crawler.text(html); crawler.regex(text, '\\d+')
crawler.crawl({ start: [url], depth: 0, maxPages: 0, out: 'out/rows.jsonl' })
crawler.export(rows, 'out/x.csv', 'csv')

// 完整抓包
capture.start({ port: 8899 })        // 本地 HTTP 代理 + HAR
capture.status(); capture.entries(); capture.export('out/cap.har'); capture.ca()

// Shell / 文件 / 存储
shell.exec('ls -la', { cwd: '/sdcard' })
files.read('out/a.json'); files.write('out/b.txt', 'x'); files.list('.')
storage.set('k', 'v'); storage.get('k')

// 任意模块
const util = require('./lib/util')
```

PC 侧（Rust 宿主）还额外有：`ui.*`、`input.*`、`screen.*`、`app.*`、`device.*`、`threads.*`、
`events.*`、`floaty.*`、`engines.*` —— 均为与 Android 侧同参的虚拟实现。
PC 侧 `require` **没有** Node 内置模块（`fs`/`http`/`crypto` 不存在），模块只能来自包内文件。

详见 [docs/02_运行时与全局API.md](docs/02_运行时与全局API.md)。

---

## 5. 抓包到底能做到多细

**脚本自身流量（最完整的来源）**：脚本所有 `net.*` 请求都在宿主 HTTP 层记录，
HTTPS 响应在那里本来就是明文，因此 HAR 里是**完整正文**——不需要 MITM。

**外部客户端流量（本地代理）**：
- HTTP：完整转发，请求/响应头 + 正文全量入 HAR
- HTTPS：CONNECT 隧道双向转发，记录 host/port/字节数（客户端自己完成 TLS）
- `capture.start({mitm:true})`：`seltran-js` 版暂未实现 TLS 终止，返回
  `mitmSupported: false`；`capture.mitm()` 返回显式 `E_MITM_UNSUPPORTED`

HAR 结构完全遵循 1.2 规范，并额外带 `_seltranbox` 段：

```json
{
  "request": { "method": "POST", "url": "…",
    "headers": [{"name":"Authorization","value":"Bearer …"}],
    "headersMap": {"Authorization":"Bearer …"},
    "queryString": [{"name":"a","value":"1"}],
    "cookies": [{"name":"sid","value":"abc"}],
    "postData": {"text":"完整正文","base64":"…","size":12} },
  "response": { "status": 200, "headersMap": {…},
    "content": {"text":"完整响应","base64":"…","size":1024} },
  "_seltranbox": { "note":"self", "host":"…", "path":"/x", "scheme":"https" }
}
```

不脱敏、不截断、不预览。详见 [docs/03_抓包与爬虫.md](docs/03_抓包与爬虫.md)。

---

## 6. 注册成 AI 工具

**55 个细粒度工具**，同一份定义导出两种格式：

```bash
seltranbox ai tools            # MCP tools/list
seltranbox ai schemas          # OpenAI function calling
seltranbox ai call http.request --args '{"url":"https://example.com"}'
```

工具分组：脚本执行/包管理（8）、运行实例（5）、HTTP/WS（6）、HTML/爬虫（11）、
抓包/HAR（10）、Shell/文件/调度/元（15）。

MCP 服务器支持 `initialize / ping / tools/list / tools/call / shutdown`；
HTTP 服务器支持 `GET /health|/tools|/session`、`POST /invoke|/batch|/rpc`。
结果**不截断**（抓包 HAR 与完整响应原样回给 Agent）。

**Android 端**是一个工具 `seltranbox`，全部动作走 `action`：

```
write / pack / unpack / info / list / run / exec          # 固定脚本包
http / fetch / download                                  # 完整 HTTP
select / extract / links / table / text / regex / crawl / export
capture.start / stop / status / entries / export / clear / ca / har.summary
shell / files.read / files.write / files.list / files.delete / files.mkdir
status / apis
```

详见 [docs/04_AI工具与MCP.md](docs/04_AI工具与MCP.md)、[docs/05_Android宿主与端侧集成.md](docs/05_Android宿主与端侧集成.md)。

---

## 7. 目录结构

```
seltranbox/
├── docs/                       6 篇实现文档
├── examples/                   示例脚本包源码
├── android/                    v1.3 遗留 Android 骨架（已被 app 侧实现取代）
├── scripts/start_ai.sh         AI 工具层启动脚本（调用 Rust 二进制）
├── mcp-config.example.json     MCP 客户端配置示例
└── *.sbox                      预打包示例

rust/crates/seltranbox-runtime/src/
├── main.rs / lib.rs            入口与模块导出（bin: seltranbox）
├── cli.rs                      15 个顶层命令（new/pack/verify/info/run/exec/keygen/
│                               ps/stop/logs/clean/net/ai/schedule/serve）
├── seltranbox.rs               宿主核心：prepare/start/执行/生命周期/审计/钩子
├── prelude.js                  注入全局对象（与 Android 侧同源）
├── openmode.rs                 零闸门常量（恒全开放）
├── packer.rs                   .sbox 打包/解包（签名可选、无体积上限）
├── signing.rs                  Ed25519 + HMAC 可选签名
├── netservice.rs               完整 HTTP + HAR + 爬虫 + 抓包代理
├── capabilities.rs             shell.exec / WebSocket / CA（MITM 暂未实现）
├── netcli.rs                   网络类能力统一分发（dispatch/handle）
├── apis.rs                     宿主 API 门面（files/storage/ui/device/…）
├── registry.rs                 运行实例注册表（ps/stop/logs/clean）
├── scheduler.rs                定时调度（once/daily/interval）
├── debug_server.rs             PC 调试桥（手写 HTTP/1.1）
├── aitools.rs                  ai 子命令 + script.exec 打包
├── aitools_spec.rs             55 个 AI 工具 schema
├── aitools_dispatch.rs         工具名 → 执行（永不 panic）
├── aitools_server.rs           MCP stdio + HTTP 服务器
└── util.rs                     JSON/哈希/合并等共用工具

rust/crates/seltran-js/         无 GC arena JS 引擎（PC 与 Android 共用）
```

---

## 8. 验收

```bash
cd rust
cargo test -p seltranbox-runtime
# test result: ok. 42 passed; 0 failed …
```

覆盖：零闸门语义 / HTTP 与 HAR 完整性 / CSS + schema 抽取 / 队列爬取 + 导出 /
Shell 完整输出 / 打包解包与签名 / 宿主生命周期 / CLI 全命令 /
本地抓包代理 → HAR / 55 工具 schema 与 dispatch 全覆盖 / MCP JSON-RPC 与 HTTP 服务器。
CLI 冒烟另测：hello 示例包、`$sb.exit(code)` 退出码、`hooks.onError/onStop`、请求 HTTPS。

---

## 9. 依赖

PC 运行时全部为 Rust crate（版本锁在 `rust/Cargo.toml` / `Cargo.lock`）：

```
serde / serde_json   JSON 与配置
reqwest              HTTP 客户端（native-tls + gzip/brotli/deflate）
tungstenite          WebSocket
scraper              CSS 选择器 / HTML 解析
regex                正则抽取
zip                  .sbox 打包/解包（deflate）
ed25519-dalek / hmac / sha2  可选签名与摘要
base64 / hex / chrono / rand_core
clap                 命令行解析
seltran-js           自研无 GC JS 引擎（workspace 内 path 依赖）
```

不再需要 Python、pip、Node.js。
Android 侧由 JNI 加载 `app/src/main/jniLibs/arm64-v8a/libseltran_js.so`（`scripts/build-rust-native.sh` 构建）。

---

## 10. 与旧 Python/Node 版的已知差异

Rust 重写逐函数对齐旧行为，但以下点明确不同（都不影响 55 个工具与 CLI 主链路）：

| 项 | 现状 |
|---|---|
| MITM HTTPS 解密 | 未实现：`capture.mitm` 返回 `E_MITM_UNSUPPORTED`，`capture.start({mitm:true})` 返回 `mitmSupported:false`；HTTP 代理与 CONNECT 隧道照常工作 |
| 本地 CA | 改用 Ed25519 重新生成；旧目录里已有 RSA `ca.key` 时返回 `E_CRYPTO`（删掉旧 CA 目录即可重新生成） |
| `net.ws` | `wss://` + `verifySsl:false` 不支持；非字符串消息按紧凑 JSON 传输 |
| `crawler.*` | `scraper` 不支持部分 BeautifulSoup 专有伪类；非法选择器/正则返回空而非抛异常 |
| `shell.exec` | stdout/stderr 统一换行并按 UTF-8 lossy 解码；未传 `stdin` 时用 `Stdio::null()` |
| HTTP 细节 | 多值响应头合并为单值；跨主机重定向不自动携带 `Authorization`；charset 仅常用子集 |
| 打包/解包 | 错误码统一为 `E_SIGNING`；解包时 `files` 非数组视为空；读取 manifest 非法 JSON 返回 `E_MANIFEST_SCHEMA` |
| `apis` 输出 | JSON 字段按键字典序输出（旧 Python dict 保序） |
| `ai` 结果 | `to_json("mcp")` 出 MCP、其余出 OpenAI；`ai test` 提示改用 `cargo test -p seltranbox-runtime` |
| 调试桥 | `POST /run` 非 dryRun 在后台线程真实执行脚本包 |
