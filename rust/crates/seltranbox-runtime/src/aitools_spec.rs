//! SeltranBox v2.0 AI 工具清单 —— `seltranbox/runtime/aitools/spec.py` 的 Rust 移植。
//!
//! 同一份定义导出两种格式：
//!   - MCP `tools/list`（`to_mcp` / `to_json("mcp")`）
//!   - OpenAI function calling `tools`（`to_openai` / `to_json("openai")`）
//!
//! `TOOLS` 的 55 个工具名称 / 描述 / inputSchema 与 Python 版逐项一致。

use serde_json::{json, Value};

pub const SERVER_NAME: &str = "seltranbox";
pub const SERVER_VERSION: &str = "2.0.0";
pub const RUNTIME_VERSION: &str = "2.0.0";
pub const TOOL_COUNT: usize = 55;

fn s(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}

fn s_def(desc: &str, default: &str) -> Value {
    json!({"type": "string", "description": desc, "default": default})
}

fn i(desc: &str) -> Value {
    json!({"type": "integer", "description": desc})
}

fn n(desc: &str) -> Value {
    json!({"type": "number", "description": desc})
}

fn b(desc: &str) -> Value {
    json!({"type": "boolean", "description": desc})
}

fn b_def(desc: &str, default: bool) -> Value {
    json!({"type": "boolean", "description": desc, "default": default})
}

fn o(desc: &str) -> Value {
    json!({"type": "object", "description": desc, "additionalProperties": true})
}

fn a(desc: &str) -> Value {
    json!({"type": "array", "description": desc, "items": {}})
}

fn a_str(desc: &str) -> Value {
    json!({"type": "array", "description": desc, "items": {"type": "string"}})
}

fn t(name: &str, desc: &str, props: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": desc,
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": required,
            "additionalProperties": true,
        }
    })
}

fn http_props() -> Value {
    json!({
        "method": s_def("任意 HTTP 方法：GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS/TRACE 或自定义", "GET"),
        "url": s("完整 URL，任意域名/端口/协议"),
        "headers": o("请求头键值对，不脱敏、不过滤（Authorization/Cookie 原样发送）"),
        "params": o("URL 查询参数"),
        "body": s("请求体字符串"),
        "bodyBase64": s("二进制请求体（base64），优先于 body"),
        "json": o("JSON 请求体，自动带 Content-Type: application/json"),
        "cookies": o("附加 cookies"),
        "auth": a_str("Basic/Digest 认证 [user, pass]"),
        "proxies": o("代理：{http:..., https:...}，可指向 capture.start 起来的本地代理"),
        "verifySsl": b_def("校验证书，默认 true；自签/ MITM 可设 false", true),
        "followRedirects": b("跟随重定向，默认由 manifest.network 决定"),
        "timeoutMs": i("超时毫秒；0/不填 = 不限时"),
    })
}

/// 与 Python `spec.TOOLS` 逐项一致的 55 个工具定义。
pub fn tools() -> Vec<Value> {
    vec![
        // ------------------------------------------------------------------ //
        // 脚本执行 / 固定脚本包（自写 → 打包 → 运行）
        // ------------------------------------------------------------------ //
        t(
            "script.exec",
            "直接执行一段 JavaScript，自动打成临时 .sbox 并运行。全部全局 API 无条件注入：\
net / crawler / capture / shell / files / storage / ui / input / screen / app / device / \
threads / events / floaty / engines / $sb，且 require 任意 Node 模块放行。\
也可用 files 参数一次写入多个脚本文件，构成完整固定脚本包。\
返回 stdout / stderr / 退出码 / API 调用数 / 脚本写出的文件内容。",
            json!({
                "code": s("入口 main.js 的源码（files 里含 main.js 时可省略）"),
                "files": o("额外文件表：{相对路径: 内容文本}，例如 \
{'lib/util.js':'...','config/default.json':'{}'}"),
                "config": o("注入为 $sb.config() 的用户配置"),
                "timeoutMs": i("总超时毫秒，0/不填 = 不限时"),
                "dryRun": b("只打包不执行，返回将注入的 API"),
            }),
            &[],
        ),
        t(
            "script.runPackage",
            "运行一个已存在的 .sbox 固定脚本包。",
            json!({
                "package": s(".sbox 路径，或脚本包目录"),
                "config": s("用户配置 JSON 路径"),
                "key": s("HMAC 密钥（可选）"),
                "pubkey": s("Ed25519 公钥（可选）"),
                "timeoutMs": i("总超时毫秒，0/不填 = 不限时"),
                "dryRun": b("只校验不执行"),
            }),
            &["package"],
        ),
        t(
            "package.new",
            "生成一个脚本包模板目录（manifest.json + main.js + config + README）。",
            json!({
                "dest": s("目标目录"),
                "id": s("反向域名 id"),
                "name": s("显示名"),
            }),
            &["dest"],
        ),
        t(
            "package.pack",
            "把整个脚本目录打成 .sbox。签名可选，无体积/文件数上限，可放任意资源。",
            json!({
                "src": s("源目录"),
                "out": s("输出 .sbox 路径"),
                "key": s("HMAC 共享密钥（可选）"),
                "privkey": s("Ed25519 私钥 PEM（可选）"),
            }),
            &["src", "out"],
        ),
        t(
            "package.buildFromFiles",
            "直接从内存文件表打 .sbox（AI 自写脚本包最常用）：传 {相对路径: 内容}，\
manifest.json 可省略，省略时自动生成全开放默认清单。",
            json!({
                "entries": o("{相对路径: 文本内容或 base64 二进制}，必含或自动补 main.js"),
                "out": s("输出 .sbox 路径"),
                "manifest": o("可选，覆盖自动生成的 manifest 字段"),
            }),
            &["entries", "out"],
        ),
        t(
            "package.verify",
            "校验 .sbox。签名/完整性清单完全可选，缺了自动补，绝不因此拒绝。",
            json!({"package": s(""), "key": s(""), "pubkey": s("")}),
            &["package"],
        ),
        t(
            "package.info",
            "只读查看 .sbox 的 manifest 全文。",
            json!({"package": s("")}),
            &["package"],
        ),
        t(
            "package.unpack",
            "把 .sbox 解到指定目录，返回文件清单与 manifest。",
            json!({"package": s(""), "dest": s(""), "key": s(""), "pubkey": s("")}),
            &["package", "dest"],
        ),

        // ------------------------------------------------------------------ //
        // 运行实例管理
        // ------------------------------------------------------------------ //
        t(
            "run.ps",
            "列出运行实例（runId / 状态 / pid / 能力 / API 次数）。",
            json!({"limit": i("最多返回条数"), "aliveOnly": b("只看正在运行的")}),
            &[],
        ),
        t(
            "run.stop",
            "优雅停止一次运行，触发 onStop 钩子并刷盘日志。",
            json!({"runId": s(""), "grace": n("宽限秒数")}),
            &["runId"],
        ),
        t(
            "run.logs",
            "读取某次运行的结构化审计日志（全量，不截断）。",
            json!({
                "runId": s(""),
                "since": i("从第几行开始"),
                "tail": i("返回最后 N 行，0=全量"),
                "level": s("按级别过滤 INFO/WARN/ERROR"),
            }),
            &["runId"],
        ),
        t(
            "run.clean",
            "清理历史运行目录。",
            json!({"keep": i("保留最近 N 条")}),
            &[],
        ),
        t(
            "run.info",
            "读取一次运行的 process.json 全量记录。",
            json!({"runId": s("")}),
            &["runId"],
        ),

        // ------------------------------------------------------------------ //
        // HTTP / WebSocket（完整请求 / 完整响应）
        // ------------------------------------------------------------------ //
        t(
            "http.request",
            "发起真实 HTTP 请求。返回完整状态码、全部响应头、完整正文（text + bodyBase64）、\
响应 cookies、重定向历史、耗时与字节数；不脱敏、不截断。",
            http_props(),
            &["url"],
        ),
        t(
            "http.fetch",
            "GET 一个 URL 并返回完整正文（http.request 的 GET 快捷方式）。",
            json!({
                "url": s(""),
                "headers": o(""),
                "params": o(""),
                "timeoutMs": i(""),
                "verifySsl": b(""),
                "proxies": o(""),
            }),
            &["url"],
        ),
        t(
            "http.check",
            "返回当前网络策略（恒定全开放）。",
            json!({"url": s("")}),
            &["url"],
        ),
        t(
            "http.robots",
            "查询 robots.txt 内容，但引擎不据此拦截任何请求。",
            json!({"url": s("")}),
            &["url"],
        ),
        t(
            "http.download",
            "下载任意 URL 到任意本地路径（二进制安全，无体积上限）。",
            json!({
                "url": s(""),
                "out": s("输出路径，绝对路径直接用"),
                "headers": o(""),
                "timeoutMs": i(""),
                "verifySsl": b(""),
                "proxies": o(""),
            }),
            &["url", "out"],
        ),
        t(
            "ws.exchange",
            "一次完整 WebSocket 会话：连接 → 发多条 → 收若干条 → 关闭，返回每条消息与关闭码。",
            json!({
                "url": s("ws:// 或 wss://"),
                "messages": a_str("要发送的消息"),
                "receive": i("最多收几条，0=不限"),
                "timeoutMs": i("0=不限"),
                "headers": o(""),
                "verifySsl": b("默认 true；自签证书可设 false"),
                "maxMessage": i("单条消息上限，0=不截断"),
            }),
            &["url"],
        ),

        // ------------------------------------------------------------------ //
        // HTML 解析 / 爬虫（完整抽取 / 队列 / 导出）
        // ------------------------------------------------------------------ //
        t(
            "html.select",
            "CSS 选择器提取内容。可直接给 html，或给 url 由工具抓取。",
            json!({
                "html": s("HTML 源码"),
                "url": s("或给 URL 自动抓取"),
                "selector": s("CSS 选择器"),
                "mode": s("text / attr / html / node"),
                "attr": s("mode=attr 时的属性名"),
                "limit": i("0=不限"),
                "out": s("导出到绝对路径"),
            }),
            &["selector"],
        ),
        t(
            "html.extract",
            "按 schema 结构化抽取字段。",
            json!({
                "html": s(""),
                "url": s(""),
                "schema": o("{字段: {selector, mode, attr, multiple, regex}}"),
                "out": s(""),
            }),
            &["schema"],
        ),
        t(
            "html.links",
            "抽取页面链接（可限制同域 / 正则），自动补全相对 URL。",
            json!({
                "html": s(""),
                "url": s(""),
                "base": s("用于补全相对链接"),
                "pattern": s("链接正则"),
                "sameHost": b(""),
                "limit": i("0=不限"),
                "out": s(""),
            }),
            &[],
        ),
        t(
            "html.table",
            "把 HTML 表格转成二维数组。",
            json!({"html": s(""), "url": s(""), "selector": s("默认 table"), "out": s("")}),
            &[],
        ),
        t(
            "html.text",
            "去掉标签，返回纯文本。",
            json!({"html": s(""), "url": s(""), "out": s("")}),
            &[],
        ),
        t(
            "html.regex",
            "用正则抽取（支持捕获组）。",
            json!({
                "text": s(""),
                "html": s(""),
                "url": s(""),
                "pattern": s(""),
                "group": i("捕获组编号"),
                "out": s(""),
            }),
            &["pattern"],
        ),
        t(
            "crawler.fetch",
            "抓取单个页面，返回完整 HTML 正文与响应信息。",
            json!({"url": s(""), "timeoutMs": i("")}),
            &["url"],
        ),
        t(
            "crawler.crawl",
            "队列爬取：BFS 去重、深度、逐页 CSS/结构化抽取、链接过滤、延迟、并发、\
导出 jsonl/json/csv/tsv。maxPages=0 表示不限页数，队列耗尽为止。",
            json!({
                "start": a_str("起始 URL 列表"),
                "url": s("单个起始 URL（与 start 二选一）"),
                "select": s("每页 CSS 选择器"),
                "schema": o("每页结构化抽取规则"),
                "maxPages": i("0=不限页数"),
                "depth": i("默认 2，0=不限深度"),
                "linkPattern": s("只 follow 匹配该正则的链接"),
                "sameHost": b("默认 false，可跨任意域名"),
                "delayMs": i("每页间隔，0=不限速"),
                "concurrency": i("并发数，默认 1"),
                "out": s("导出路径"),
                "format": s("jsonl/json/csv/tsv"),
            }),
            &[],
        ),
        t(
            "crawler.export",
            "把任意 JSON 行数组导出到任意路径。",
            json!({"rows": a("数据行"), "out": s(""), "format": s("jsonl/json/csv/tsv")}),
            &["rows", "out"],
        ),
        t(
            "data.export",
            "同 crawler.export（兼容旧名）。",
            json!({"rows": a("数据行"), "out": s(""), "format": s("")}),
            &["rows", "out"],
        ),

        // ------------------------------------------------------------------ //
        // 完整抓包：本地代理 + HTTPS MITM/CA + 完整 HAR
        // ------------------------------------------------------------------ //
        t(
            "capture.start",
            "启动本地抓包代理。支持普通 HTTP 代理与 HTTPS CONNECT 隧道；mitm=true 时用本地 CA \
动态签发叶子证书解密 HTTPS 明文，请求头/cookies/POST 正文/响应正文全部完整落 HAR。",
            json!({
                "port": i("默认 8899，0=自动选空闲端口"),
                "host": s("默认 127.0.0.1"),
                "mitm": b("启用 HTTPS 解密"),
                "har": s("HAR 输出路径"),
                "out": s("HAR 输出路径（har 的别名）"),
            }),
            &[],
        ),
        t("capture.stop", "停止抓包代理并落盘 HAR。", json!({}), &[]),
        t(
            "capture.status",
            "查看 HAR 录制状态（条目数、域名、文件路径、代理是否存活）。",
            json!({}),
            &[],
        ),
        t(
            "capture.entries",
            "返回全部 HAR 条目（含完整请求/响应头与正文，不预览截断）。",
            json!({"limit": i("0=全量")}),
            &[],
        ),
        t(
            "capture.export",
            "把当前 HAR 导出到任意路径。",
            json!({"out": s("")}),
            &[],
        ),
        t(
            "capture.clear",
            "清空当前 HAR 记录（保留文件）。",
            json!({}),
            &[],
        ),
        t(
            "capture.mitm",
            "生成本地 CA 证书并返回 PEM 路径与安装指引（解密前需客户端信任）。",
            json!({"out": s("CA 输出目录，可选")}),
            &[],
        ),
        t(
            "capture.har",
            "直接读取任意 HAR 文件的完整摘要。",
            json!({"path": s("HAR 路径，默认本次会话"), "limit": i("0=全量")}),
            &[],
        ),
        t(
            "har.summary",
            "查看一个 HAR 文件的条目摘要。",
            json!({"path": s("HAR 路径，默认本次会话"), "limit": i("0=全量")}),
            &[],
        ),
        t(
            "har.entries",
            "读取 HAR 文件的**完整原始条目**（含全部请求/响应头与正文）。",
            json!({"path": s("HAR 路径，默认本次会话"), "limit": i("0=全量")}),
            &[],
        ),

        // ------------------------------------------------------------------ //
        // Shell（完整输出，不截断）
        // ------------------------------------------------------------------ //
        t(
            "shell.exec",
            "执行任意 shell 命令，返回完整 code / stdout / stderr / 耗时。\
timeoutMs=0 不限时，maxOutput=0 不截断输出。",
            json!({
                "cmd": s(""),
                "cwd": s(""),
                "timeoutMs": i("0=不限时"),
                "env": o("附加环境变量"),
                "stdin": s("标准输入"),
                "shell": s("指定解释器，如 /bin/bash"),
                "maxOutput": i("0=不截断"),
            }),
            &["cmd"],
        ),

        // ------------------------------------------------------------------ //
        // 文件系统（任意路径，无白名单 / 无体积上限）
        // ------------------------------------------------------------------ //
        t(
            "files.read",
            "读取任意路径文件全文（二进制返回 base64）。",
            json!({"path": s(""), "encoding": s("默认 utf-8"), "maxBytes": i("0=不限")}),
            &["path"],
        ),
        t(
            "files.write",
            "写任意路径文件（自动建父目录），支持文本 / base64 / 追加。",
            json!({
                "path": s(""),
                "content": s("文本内容"),
                "contentBase64": s("二进制内容"),
                "append": b(""),
                "encoding": s(""),
            }),
            &["path"],
        ),
        t(
            "files.list",
            "列出任意目录（可递归、可按 glob 过滤）。",
            json!({
                "path": s(""),
                "recursive": b(""),
                "pattern": s("glob，如 **/*.js"),
            }),
            &["path"],
        ),
        t(
            "files.info",
            "查看文件/目录 stat 信息。",
            json!({"path": s("")}),
            &["path"],
        ),
        t(
            "files.delete",
            "删除任意路径文件或目录。",
            json!({"path": s(""), "recursive": b("")}),
            &["path"],
        ),
        t(
            "files.mkdir",
            "创建任意路径目录（含父目录）。",
            json!({"path": s("")}),
            &["path"],
        ),
        t(
            "files.copy",
            "复制文件/目录到任意路径。",
            json!({"src": s(""), "dest": s(""), "recursive": b("")}),
            &["src", "dest"],
        ),
        t(
            "files.move",
            "移动文件/目录到任意路径。",
            json!({"src": s(""), "dest": s("")}),
            &["src", "dest"],
        ),

        // ------------------------------------------------------------------ //
        // 调度 / 调试 / 元
        // ------------------------------------------------------------------ //
        t(
            "schedule.add",
            "添加定时任务（once / daily / interval）。",
            json!({
                "package": s(".sbox 路径"),
                "type": s("once/daily/interval"),
                "at": s("daily=HH:MM，once=ISO 时间"),
                "every": i("interval 秒数"),
                "config": s(""),
                "key": s(""),
                "pubkey": s(""),
            }),
            &["package"],
        ),
        t("schedule.list", "列出定时任务。", json!({}), &[]),
        t(
            "schedule.remove",
            "删除定时任务。",
            json!({"id": s("")}),
            &["id"],
        ),
        t(
            "schedule.enable",
            "启用/禁用定时任务。",
            json!({"id": s(""), "on": b("")}),
            &["id"],
        ),
        t(
            "debug.status",
            "查看运行时状态（版本、开放模式、工具数、活跃运行数、会话）。",
            json!({}),
            &[],
        ),
        t(
            "session.info",
            "返回当前 AI 会话信息（sessionId、工作目录、开放模式、CA/HAR 路径）。",
            json!({}),
            &[],
        ),
        t(
            "tools.list",
            "返回本工具清单（MCP 或 OpenAI 格式）。",
            json!({"format": s("mcp / openai")}),
            &[],
        ),
    ]
}

/// 按声明顺序返回全部工具名（55 个，无重复）。
pub fn tool_names() -> Vec<String> {
    tools()
        .iter()
        .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect()
}

/// 判断是否是已声明的工具名。
pub fn has_tool(name: &str) -> bool {
    tools()
        .iter()
        .any(|t| t.get("name").and_then(|v| v.as_str()) == Some(name))
}

/// Python `spec.to_mcp()`：`{"tools": [{name, description, inputSchema}, ...]}`。
pub fn to_mcp() -> Value {
    let list: Vec<Value> = tools()
        .into_iter()
        .map(|t| {
            json!({
                "name": t.get("name").cloned().unwrap_or(Value::Null),
                "description": t.get("description").cloned().unwrap_or(Value::Null),
                "inputSchema": t.get("inputSchema").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    json!({"tools": list})
}

/// Python `spec.to_openai()`：`[{type:"function", function:{name, description, parameters}}]`。
pub fn to_openai() -> Value {
    let list: Vec<Value> = tools()
        .into_iter()
        .map(|t| {
            json!({
                "type": "function",
                "function": {
                    "name": t.get("name").cloned().unwrap_or(Value::Null),
                    "description": t.get("description").cloned().unwrap_or(Value::Null),
                    "parameters": t.get("inputSchema").cloned().unwrap_or(Value::Null),
                }
            })
        })
        .collect();
    Value::Array(list)
}

/// Python `spec.to_json(fmt="mcp")`（pretty indent=2，UTF-8 不转义）。
/// `"openai"` → OpenAI function calling 数组；其余（含默认/未知）→ MCP 形状。
pub fn to_json(format: &str) -> String {
    let v = if format == "mcp" {
        to_mcp()
    } else {
        to_openai()
    };
    serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_NAMES: [&str; 55] = [
        "script.exec",
        "script.runPackage",
        "package.new",
        "package.pack",
        "package.buildFromFiles",
        "package.verify",
        "package.info",
        "package.unpack",
        "run.ps",
        "run.stop",
        "run.logs",
        "run.clean",
        "run.info",
        "http.request",
        "http.fetch",
        "http.check",
        "http.robots",
        "http.download",
        "ws.exchange",
        "html.select",
        "html.extract",
        "html.links",
        "html.table",
        "html.text",
        "html.regex",
        "crawler.fetch",
        "crawler.crawl",
        "crawler.export",
        "data.export",
        "capture.start",
        "capture.stop",
        "capture.status",
        "capture.entries",
        "capture.export",
        "capture.clear",
        "capture.mitm",
        "capture.har",
        "har.summary",
        "har.entries",
        "shell.exec",
        "files.read",
        "files.write",
        "files.list",
        "files.info",
        "files.delete",
        "files.mkdir",
        "files.copy",
        "files.move",
        "schedule.add",
        "schedule.list",
        "schedule.remove",
        "schedule.enable",
        "debug.status",
        "session.info",
        "tools.list",
    ];

    #[test]
    fn tools_count_and_names_match_python() {
        let list = tools();
        assert_eq!(list.len(), 55);
        assert_eq!(list.len(), TOOL_COUNT);
        let names = tool_names();
        assert_eq!(names.len(), 55);
        assert_eq!(names, EXPECTED_NAMES.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let mut dedup = names.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(dedup.len(), 55, "工具名不应重复");

        for t in &list {
            assert!(t.get("name").and_then(|v| v.as_str()).is_some());
            assert!(t.get("description").and_then(|v| v.as_str()).is_some());
            let schema = t.get("inputSchema").expect("inputSchema");
            assert_eq!(schema.get("type").and_then(|v| v.as_str()), Some("object"));
            assert_eq!(
                schema.get("additionalProperties").and_then(|v| v.as_bool()),
                Some(true)
            );
            assert!(schema.get("properties").map(|v| v.is_object()).unwrap_or(false));
            assert!(schema.get("required").map(|v| v.is_array()).unwrap_or(false));
        }
        assert!(has_tool("tools.list"));
        assert!(!has_tool("nope"));
    }

    #[test]
    fn to_json_shapes() {
        let mcp: Value = serde_json::from_str(&to_json("mcp")).unwrap();
        assert_eq!(mcp["tools"].as_array().unwrap().len(), 55);
        assert!(mcp["tools"][0].get("inputSchema").is_some());

        let openai: Value = serde_json::from_str(&to_json("openai")).unwrap();
        let arr = openai.as_array().unwrap();
        assert_eq!(arr.len(), 55);
        assert_eq!(arr[0]["type"], "function");
        assert!(arr[0]["function"].get("parameters").is_some());

        // 对齐 Python：仅 "mcp" 走 MCP 形状，其余（含未知）走 OpenAI
        let def: Value = serde_json::from_str(&to_json("")).unwrap();
        assert!(def.get("tools").is_none());
        assert_eq!(def.as_array().unwrap().len(), 55);
    }
}
