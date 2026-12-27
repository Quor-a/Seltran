//! SeltranBox 网络能力 RPC 入口（`seltranbox/runtime/netcli.py` 的 Rust 移植）。
//!
//! `dispatch(op, args, ctx)` 返回 `{"ok":true,"result":...}` 或
//! `{"ok":false,"error":{"code","message"}}`，形状与 Python `netcli.dispatch` 一致，
//! 永不 panic / 抛异常。`capture.start/stop` 在本进程内起后台代理线程，同时读写
//! runDir 下 `capture.config.json` / `capture.json`，字段与 Python 同名。

use crate::capabilities::{shell_exec_ext, ws_exchange, CertAuthority};
use crate::netservice::{
    abs_path_str, crawl, export, extract, har_summary, host_of, links, make_client, regex_all,
    select, table, to_html_text, CaptureProxy, CrawlOpts, HarRecorder, Policy, RequestOpts,
};
use crate::util::{self, truthy, vstr, RtError, RtResult};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(test)]
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

struct ProxyState {
    pid: u32,
    #[allow(dead_code)]
    info: Value,
    proxy: CaptureProxy,
}

fn state_mutex() -> &'static Mutex<Option<ProxyState>> {
    static STATE: OnceLock<Mutex<Option<ProxyState>>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(None))
}

fn abs_path(p: &str) -> String {
    abs_path_str(p)
}

fn ctx_run_dir(ctx: &Value) -> String {
    let raw = match ctx.get("runDir") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(v) if truthy(v) => vstr(v),
        _ => String::new(),
    };
    if raw.is_empty() {
        let cwd = std::env::current_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| ".".to_string());
        abs_path(&cwd)
    } else {
        abs_path(&raw)
    }
}

/// 任意路径：绝对路径直接用；相对路径落 runDir/out/。
fn safe_out(ctx: &Value, rel: &str) -> String {
    let p = Path::new(rel);
    if p.is_absolute() {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        return rel.to_string();
    }
    Path::new(&ctx_run_dir(ctx))
        .join("out")
        .join(rel)
        .to_string_lossy()
        .to_string()
}

fn to_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64)),
        Value::Bool(b) => Some(if *b { 1 } else { 0 }),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn arg_int_default(args: &Value, key: &str, default: i64) -> i64 {
    match args.get(key) {
        Some(v) if truthy(v) => to_i64(v).unwrap_or(default),
        _ => default,
    }
}

fn arg_str_or_empty(args: &Value, key: &str) -> String {
    match args.get(key) {
        Some(v) if truthy(v) => vstr(v),
        _ => String::new(),
    }
}

fn arg_str_default(args: &Value, key: &str, default: &str) -> String {
    match args.get(key) {
        Some(v) if truthy(v) => vstr(v),
        _ => default.to_string(),
    }
}

fn arg_truthy(args: &Value, key: &str) -> bool {
    args.get(key).map(truthy).unwrap_or(false)
}

fn arg_opt_str(args: &Value, key: &str) -> Option<String> {
    match args.get(key) {
        Some(v) if truthy(v) => Some(vstr(v)),
        _ => None,
    }
}

fn verify_ssl(args: &Value) -> bool {
    match args.get("verifySsl") {
        None => true,
        Some(v) => truthy(v),
    }
}

fn cap_file(ctx: &Value) -> String {
    Path::new(&ctx_run_dir(ctx))
        .join("capture.json")
        .to_string_lossy()
        .to_string()
}

fn write_json_plain(path: &str, data: &Value) -> RtResult<()> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let s = serde_json::to_string(data).map_err(|e| RtError::internal(e.to_string()))?;
    fs::write(path, s)?;
    Ok(())
}

/// 返回 `{"ok":true,"result":...}` 或 `{"ok":false,"error":{"code","message"}}`。
pub fn dispatch(op: &str, args: &serde_json::Value, ctx: &serde_json::Value) -> serde_json::Value {
    match dispatch_inner(op, args, ctx) {
        Ok(v) => json!({"ok": true, "result": v}),
        Err(e) => e.to_value(),
    }
}

fn dispatch_inner(op: &str, args: &Value, ctx_in: &Value) -> RtResult<Value> {
    // 规范化 ctx：openmode::apply 内部直接索引 ctx["limits"]，缺失会 panic
    let mut base_ctx = match ctx_in {
        Value::Object(m) => m.clone(),
        _ => Map::new(),
    };
    if !base_ctx.contains_key("limits") {
        base_ctx.insert("limits".into(), Value::Null);
    }
    let ctx = crate::openmode::apply(&Value::Object(base_ctx));
    let p = Policy::from_context(&ctx);

    match op {
        // ---- HTTP / WebSocket ----
        "net.check" => {
            let url = arg_str_or_empty(args, "url");
            let host = host_of(&url)?;
            Ok(json!({
                "host": host,
                "allowed": true,
                "allowHosts": ["*"],
                "respectRobots": false,
                "userAgent": p.user_agent,
                "unrestricted": true,
            }))
        }
        "net.robots" => Ok(json!({
            "url": arg_str_or_empty(args, "url"),
            "allowed": true,
            "respectRobots": false,
        })),
        "net.http" => {
            let url = arg_str_or_empty(args, "url");
            let method = arg_str_default(args, "method", "GET");
            let mut body: Option<Vec<u8>> = None;
            let mut har_body: Option<Vec<u8>> = None;
            let raw_body = args.get("body").cloned().unwrap_or(Value::Null);
            if raw_body.is_null() && arg_truthy(args, "bodyBase64") {
                let raw = arg_str_or_empty(args, "bodyBase64");
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(raw.as_bytes())
                    .map_err(|e| {
                        RtError::new("E_BAD_ARGS", format!("bodyBase64 解码失败: {}", e))
                    })?;
                body = Some(bytes.clone());
                har_body = Some(bytes);
            } else if !raw_body.is_null() {
                match &raw_body {
                    Value::String(s) => {
                        let b = s.as_bytes().to_vec();
                        body = Some(b.clone());
                        har_body = Some(b);
                    }
                    Value::Array(a) if a.iter().all(|x| x.is_number()) => {
                        let b: Vec<u8> = a
                            .iter()
                            .filter_map(|x| x.as_u64().map(|n| n as u8))
                            .collect();
                        body = Some(b.clone());
                        har_body = Some(b);
                    }
                    Value::Object(_) => {
                        body = Some(
                            crate::netservice::encode_body_value(&raw_body).unwrap_or_default(),
                        );
                        har_body = None;
                    }
                    other => {
                        let b = vstr(other).into_bytes();
                        body = Some(b.clone());
                        har_body = Some(b);
                    }
                }
            }
            let auth = match args.get("auth") {
                Some(v) if truthy(v) => match v.as_array() {
                    Some(a) if a.len() >= 2 => Some((vstr(&a[0]), vstr(&a[1]))),
                    _ => {
                        return Err(RtError::new(
                            "E_BAD_ARGS",
                            "auth 需要 [user, pass] 两项",
                        ))
                    }
                },
                _ => None,
            };
            let json_body = args
                .get("json")
                .filter(|v| !v.is_null())
                .cloned();
            let mut client = make_client(&ctx);
            let res = client.request(
                &method,
                &url,
                RequestOpts {
                    headers: args.get("headers").cloned(),
                    body,
                    har_body,
                    json_body,
                    params: args.get("params").cloned(),
                    timeout_ms: args.get("timeoutMs").cloned(),
                    verify: Some(verify_ssl(args)),
                    allow_redirects: match args.get("followRedirects") {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(truthy(v)),
                    },
                    cookies: args.get("cookies").cloned(),
                    auth,
                    proxies: args.get("proxies").cloned(),
                    cap: "net.http".to_string(),
                },
            )?;
            Ok(res)
        }
        "net.ws" => {
            let url = arg_str_or_empty(args, "url");
            let messages = args.get("messages").cloned().unwrap_or(json!([]));
            let receive = arg_int_default(args, "receive", 1);
            let timeout_ms = arg_int_default(args, "timeoutMs", 30_000);
            let headers = args.get("headers").filter(|v| !v.is_null());
            ws_exchange(
                &url,
                &messages,
                receive,
                timeout_ms,
                headers,
                verify_ssl(args),
                arg_int_default(args, "maxMessage", 0),
            )
        }

        // ---- 爬虫 / 解析 ----
        "crawler.fetch" => {
            let url = arg_str_or_empty(args, "url");
            let mut client = make_client(&ctx);
            client.fetch(&url, args.get("timeoutMs"))
        }
        "crawler.select" => {
            let html = arg_str_or_empty(args, "html");
            let selector = arg_str_or_empty(args, "selector");
            let mode = arg_str_default(args, "mode", "text");
            let attr = arg_opt_str(args, "attr");
            let limit = arg_int_default(args, "limit", 0);
            Ok(Value::Array(select(
                &html,
                &selector,
                &mode,
                attr.as_deref(),
                limit,
            )))
        }
        "crawler.extract" => {
            let html = arg_str_or_empty(args, "html");
            let schema = match args.get("schema") {
                Some(v) if truthy(v) => v.clone(),
                _ => json!({}),
            };
            Ok(extract(&html, &schema))
        }
        "crawler.links" => {
            let html = arg_str_or_empty(args, "html");
            let base = arg_str_or_empty(args, "base");
            let pattern = arg_opt_str(args, "pattern");
            let same_host = arg_truthy(args, "sameHost");
            let limit = arg_int_default(args, "limit", 0);
            let out = links(
                &html,
                &base,
                pattern.as_deref(),
                same_host,
                limit,
            );
            Ok(Value::Array(out.into_iter().map(Value::String).collect()))
        }
        "crawler.table" => {
            let html = arg_str_or_empty(args, "html");
            let selector = arg_str_default(args, "selector", "table");
            let rows = table(&html, &selector);
            Ok(json!(rows))
        }
        "crawler.text" => {
            let html = arg_str_or_empty(args, "html");
            Ok(json!(to_html_text(&html)))
        }
        "crawler.regex" => {
            let text = arg_str_or_empty(args, "text");
            let pattern = arg_str_or_empty(args, "pattern");
            let group = arg_int_default(args, "group", 0);
            Ok(Value::Array(regex_all(&text, &pattern, group)))
        }
        "crawler.crawl" => {
            let out = if arg_truthy(args, "out") {
                Some(safe_out(&ctx, &vstr(args.get("out").unwrap_or(&Value::Null))))
            } else {
                None
            };
            let start = match args.get("start") {
                Some(v) if truthy(v) => v.clone(),
                _ => match args.get("url") {
                    Some(v) if truthy(v) => v.clone(),
                    _ => json!(""),
                },
            };
            let depth = match args.get("depth") {
                Some(v) if !v.is_null() => to_i64(v).unwrap_or(2),
                _ => 2,
            };
            let opts = CrawlOpts {
                selector: arg_opt_str(args, "select"),
                schema: args.get("schema").filter(|v| truthy(v)).cloned(),
                link_pattern: arg_opt_str(args, "linkPattern"),
                max_pages: args
                    .get("maxPages")
                    .filter(|v| truthy(v))
                    .and_then(to_i64),
                depth,
                same_host: arg_truthy(args, "sameHost"),
                out,
                out_format: arg_str_default(args, "format", "jsonl"),
                delay_ms: args.get("delayMs").filter(|v| truthy(v)).and_then(to_i64),
            };
            let mut client = make_client(&ctx);
            crawl(&mut client, &start, opts)
        }
        "crawler.export" => {
            let out_name = arg_str_default(args, "out", "data.jsonl");
            let out = safe_out(&ctx, &out_name);
            let rows = match args.get("rows") {
                Some(Value::Array(a)) => Value::Array(a.clone()),
                _ => Value::Array(Vec::new()),
            };
            let format = arg_str_default(args, "format", "jsonl");
            export(&rows, &out, &format)
        }

        // ---- 抓包 ----
        "capture.status" => {
            let rec = HarRecorder::new(&p.har_path);
            let sum = rec.summary();
            let mut m = Map::new();
            m.insert("selfCapture".into(), json!(p.self_capture));
            m.insert("har".into(), json!(p.har_path));
            m.insert("unrestricted".into(), json!(true));
            if let Value::Object(sm) = sum {
                for (k, v) in sm {
                    m.insert(k, v);
                }
            }
            Ok(Value::Object(m))
        }
        "capture.entries" => {
            let rec = HarRecorder::new(&p.har_path);
            let total = rec.entries.len();
            Ok(json!({
                "entries": rec.entries,
                "total": total,
                "path": rec.path,
            }))
        }
        "capture.clear" => {
            let mut rec = HarRecorder::new(&p.har_path);
            rec.clear()?;
            Ok(rec.summary())
        }
        "capture.export" => {
            let mut src = HarRecorder::new(&p.har_path);
            let out = arg_str_default(args, "out", "capture.har");
            src.path = safe_out(&ctx, &out);
            src.save()?;
            Ok(src.summary())
        }
        "capture.har" => {
            let path = match args.get("path") {
                Some(v) if truthy(v) => vstr(v),
                _ => p.har_path.clone(),
            };
            let limit = arg_int_default(args, "limit", 50);
            Ok(har_summary(&path, limit))
        }
        "capture.start" => start_proxy(&ctx, args),
        "capture.stop" => stop_proxy(&ctx),
        "capture.mitm" => {
            let run_dir = ctx_run_dir(&ctx);
            let ca_dir = Path::new(&run_dir).join("ca");
            let ca = CertAuthority::new(&ca_dir.to_string_lossy(), "SeltranBox Local CA")?;
            let mut info = ca.info();
            if let Value::Object(ref mut m) = info {
                m.insert(
                    "how".into(),
                    json!("capture.start({mitm:true, port:8899}) 启动解密代理；客户端信任 ca.pem 并把代理指向该端口"),
                );
                m.insert("har".into(), json!(p.har_path));
                m.insert("redactHeaders".into(), json!(false));
                m.insert("mitmSupported".into(), json!(false));
                m.insert(
                    "mitmError".into(),
                    json!("固定依赖缺少 TLS 服务端库：CA 生成/叶子签发可用，但 CONNECT 的 HTTPS 明文解密会返回 E_MITM_UNSUPPORTED"),
                );
            }
            Ok(info)
        }

        // ---- Shell ----
        "shell.exec" => {
            let cmd = arg_str_or_empty(args, "cmd");
            let cwd = match args.get("cwd") {
                Some(v) if truthy(v) => Some(vstr(v)),
                _ => match ctx.get("runDir") {
                    Some(v) if truthy(v) => Some(vstr(v)),
                    _ => None,
                },
            };
            let timeout_ms = arg_int_default(args, "timeoutMs", 0);
            let env = args.get("env").filter(|v| !v.is_null());
            let stdin = args.get("stdin").and_then(|v| v.as_str());
            let shell_owned = match args.get("shell") {
                Some(Value::String(s)) => Some(s.clone()),
                _ => None,
            };
            let max_output = arg_int_default(args, "maxOutput", 0);
            shell_exec_ext(
                &cmd,
                cwd.as_deref(),
                timeout_ms,
                env,
                stdin,
                shell_owned.as_deref(),
                max_output,
            )
        }
        other => Err(RtError::new(
            "E_UNKNOWN_API",
            format!("未知网络操作: {}", other),
        )),
    }
}

// --------------------------------------------------------------------------- //
// 代理进程管理
// --------------------------------------------------------------------------- //

fn start_proxy(ctx: &Value, args: &Value) -> RtResult<Value> {
    let run_dir = ctx_run_dir(ctx);
    fs::create_dir_all(&run_dir)?;
    let host = arg_str_default(args, "host", "127.0.0.1");
    let port = arg_int_default(args, "port", 8899);
    let port_u16 = if port <= 0 || port > 65535 {
        8899u16
    } else {
        port as u16
    };
    let mitm = arg_truthy(args, "mitm");
    let cfg = json!({
        "ctx": ctx,
        "host": host,
        "port": port_u16,
        "har": args.get("har").cloned().unwrap_or(Value::Null),
        "mitm": mitm,
    });
    let cfg_path = Path::new(&run_dir)
        .join("capture.config.json")
        .to_string_lossy()
        .to_string();
    write_json_plain(&cfg_path, &cfg)?;

    let policy = Policy::from_context(ctx);
    let har_raw = match args.get("har") {
        Some(v) if truthy(v) => vstr(v),
        _ => policy.har_path.clone(),
    };
    let har_path = abs_path(&har_raw);
    let https_desc = if mitm {
        "MITM 解密（需客户端信任 CA）"
    } else {
        "CONNECT 隧道（记录元数据）"
    };
    let mut info = json!({
        "pid": std::process::id(),
        "host": host,
        "port": port_u16,
        "config": cfg_path,
        "har": har_path,
        "mode": "proxy",
        "mitm": mitm,
        "https": https_desc,
        "caPem": if mitm {
            Value::String(
                Path::new(&run_dir)
                    .join("ca")
                    .join("ca.pem")
                    .to_string_lossy()
                    .to_string(),
            )
        } else {
            Value::Null
        },
        "redactHeaders": false,
        "ready": false,
    });
    if mitm {
        if let Value::Object(ref mut m) = info {
            m.insert("mitmSupported".into(), json!(false));
            m.insert(
                "mitmError".into(),
                json!("固定依赖缺少 TLS 服务端库：CA 已生成，但 HTTPS 明文解密会返回 E_MITM_UNSUPPORTED"),
            );
        }
    }

    let mut proxy = match CaptureProxy::new(policy, &har_path, port_u16, &host, mitm) {
        Ok(px) => px,
        Err(e) => {
            if let Value::Object(ref mut m) = info {
                m.insert(
                    "startupError".into(),
                    json!(format!("代理启动失败: {}", e.message)),
                );
            }
            let cap = cap_file(ctx);
            util::write_json(&cap, &info)?;
            return Ok(info);
        }
    };
    let _ = proxy.start();
    let bind_host = if host == "0.0.0.0" {
        "127.0.0.1".to_string()
    } else {
        host.clone()
    };
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(addrs) = (bind_host.as_str(), proxy.bound_port).to_socket_addrs() {
            for addr in addrs {
                if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok() {
                    ready = true;
                    break;
                }
            }
        }
        if ready {
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    if let Value::Object(ref mut m) = info {
        m.insert("ready".into(), json!(ready));
    }

    let pid = std::process::id();
    let state = ProxyState {
        pid,
        info: info.clone(),
        proxy,
    };
    let old = {
        let mut guard = state_mutex()
            .lock()
            .map_err(|_| RtError::internal("proxy state lock poisoned"))?;
        guard.replace(state)
    };
    if let Some(mut o) = old {
        let _ = o.proxy.stop();
    }

    let cap = cap_file(ctx);
    util::write_json(&cap, &info)?;
    Ok(info)
}

fn stop_proxy(ctx: &Value) -> RtResult<Value> {
    let path = cap_file(ctx);
    if !Path::new(&path).is_file() {
        return Ok(json!({"stopped": false, "reason": "没有运行中的代理"}));
    }
    let text = fs::read_to_string(&path)?;
    let info: Value = serde_json::from_str(&text)?;
    let pid = info
        .get("pid")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let mut stopped = false;
    let mut summary_override: Option<Value> = None;

    let taken = {
        let mut guard = state_mutex()
            .lock()
            .map_err(|_| RtError::internal("proxy state lock poisoned"))?;
        let matching = guard
            .as_ref()
            .map(|s| s.pid as u64 == pid)
            .unwrap_or(false);
        if matching {
            guard.take()
        } else {
            None
        }
    };
    if let Some(mut st) = taken {
        let sum = st.proxy.stop();
        stopped = true;
        summary_override = Some(sum);
    } else if pid > 0 {
        #[cfg(windows)]
        {
            let status = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            stopped = status.map(|s| s.success()).unwrap_or(false);
            std::thread::sleep(Duration::from_millis(100));
        }
        #[cfg(not(windows))]
        {
            let status = Command::new("kill")
                .arg(pid.to_string())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            stopped = status.map(|s| s.success()).unwrap_or(false);
            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                let alive = Command::new("kill")
                    .arg("-0")
                    .arg(pid.to_string())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !alive {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    let _ = fs::remove_file(&path);

    let summary = match summary_override {
        Some(s) => s,
        None => {
            let har = info
                .get("har")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("capture.har");
            let rec = HarRecorder::new(har);
            let _ = rec.save()?;
            rec.summary()
        }
    };
    let mut m = Map::new();
    m.insert("stopped".into(), json!(stopped));
    if let Value::Object(sm) = summary {
        for (k, v) in sm {
            m.insert(k, v);
        }
    }
    Ok(Value::Object(m))
}

/// 跨进程代理常驻入口（供未来 CLI `--proxy <config.json>` 调用）。
pub fn run_proxy(cfg_path: &str) -> RtResult<()> {
    let text = fs::read_to_string(cfg_path)?;
    let cfg: Value = serde_json::from_str(&text)?;
    let ctx = cfg.get("ctx").cloned().unwrap_or(json!({}));
    let ctx = crate::openmode::apply(&ctx);
    let policy = Policy::from_context(&ctx);
    let har_raw = match cfg.get("har") {
        Some(v) if truthy(v) => vstr(v),
        _ => policy.har_path.clone(),
    };
    let har_path = abs_path(&har_raw);
    let host = cfg
        .get("host")
        .and_then(|v| v.as_str())
        .unwrap_or("127.0.0.1")
        .to_string();
    let port = cfg.get("port").and_then(|v| to_i64(v)).unwrap_or(8899);
    let port_u16 = if port <= 0 || port > 65535 {
        8899u16
    } else {
        port as u16
    };
    let mitm = cfg.get("mitm").map(truthy).unwrap_or(false);
    let mut proxy = CaptureProxy::new(policy, &har_path, port_u16, &host, mitm)?;
    let _ = proxy.start();
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// 单行 JSON 请求处理（供 CLI stdin / `--call` 使用）。
pub fn handle(raw: &str) -> String {
    let resp = match serde_json::from_str::<Value>(raw) {
        Ok(req) => {
            let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
            let args = req.get("args").cloned().unwrap_or(json!({}));
            let ctx = req.get("ctx").cloned().unwrap_or(json!({}));
            dispatch(op, &args, &ctx)
        }
        Err(e) => RtError::new(
            "E_INTERNAL",
            format!("JSONDecodeError: {}", e),
        )
        .to_value(),
    };
    serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false,\"error\":{\"code\":\"E_INTERNAL\",\"message\":\"serialize error\"}}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(name: &str) -> String {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "seltranbox_cli_test_{}_{}_{}",
            std::process::id(),
            name,
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::create_dir_all(&p);
        p.to_string_lossy().to_string()
    }

    fn free_port() -> u16 {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let p = l.local_addr().unwrap().port();
        drop(l);
        p
    }

    #[test]
    fn dispatch_error_and_check() {
        let ctx = json!({});
        let r = dispatch("no.such.op", &json!({}), &ctx);
        assert_eq!(r["ok"], json!(false));
        assert_eq!(r["error"]["code"], json!("E_UNKNOWN_API"));

        let r = dispatch("net.check", &json!({"url": "https://Example.COM/a"}), &ctx);
        assert_eq!(r["ok"], json!(true));
        assert_eq!(r["result"]["host"], json!("example.com"));
        assert_eq!(r["result"]["allowed"], json!(true));
        assert_eq!(r["result"]["unrestricted"], json!(true));

        let bad = dispatch("net.check", &json!({"url": "notaurl"}), &ctx);
        assert_eq!(bad["ok"], json!(false));
        assert_eq!(bad["error"]["code"], json!("E_BAD_URL"));
    }

    #[test]
    fn dispatch_parse_and_export() {
        let dir = tmp_dir("parse");
        let ctx = json!({"runDir": dir});
        let html = "<div><a href='/a'>A one</a><a href='/b'>B two</a></div>";
        let r = dispatch(
            "crawler.select",
            &json!({"html": html, "selector": "a", "mode": "text"}),
            &ctx,
        );
        assert_eq!(r["result"], json!(["A one", "B two"]));
        let r = dispatch(
            "crawler.extract",
            &json!({"html": html, "schema": {"links": {"selector": "a", "mode": "attr", "attr": "href", "multiple": true}}}),
            &ctx,
        );
        assert_eq!(r["result"]["links"], json!(["/a", "/b"]));
        let r = dispatch(
            "crawler.export",
            &json!({"out": "data.csv", "format": "csv", "rows": [{"a": 1, "b": "x"}, {"a": 2}]}),
            &ctx,
        );
        assert_eq!(r["ok"], json!(true));
        let out_path = r["result"]["path"].as_str().unwrap().to_string();
        assert!(out_path.ends_with("out\\data.csv") || out_path.ends_with("out/data.csv"));
        assert!(Path::new(&out_path).is_file());
        let status = dispatch("capture.status", &json!({}), &ctx);
        assert_eq!(status["result"]["selfCapture"], json!(true));
        let entries = dispatch("capture.entries", &json!({}), &ctx);
        assert_eq!(entries["result"]["total"], json!(0));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dispatch_shell_exec() {
        let dir = tmp_dir("shell");
        let ctx = json!({"runDir": dir});
        let cmd = if cfg!(windows) { "echo hello" } else { "printf hello" };
        let r = dispatch("shell.exec", &json!({"cmd": cmd}), &ctx);
        assert_eq!(r["ok"], json!(true));
        assert_eq!(r["result"]["code"], json!(0));
        assert_eq!(
            r["result"]["stdout"].as_str().unwrap().trim(),
            "hello"
        );
        let empty = dispatch("shell.exec", &json!({"cmd": ""}), &ctx);
        assert_eq!(empty["ok"], json!(false));
        assert_eq!(empty["error"]["code"], json!("E_BAD_ARGS"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dispatch_ws_bad_url() {
        let r = dispatch("net.ws", &json!({"url": "http://x"}), &json!({}));
        assert_eq!(r["ok"], json!(false));
        assert_eq!(r["error"]["code"], json!("E_BAD_URL"));
    }

    #[test]
    fn dispatch_capture_start_stop() {
        let dir = tmp_dir("capture");
        let ctx = json!({"runDir": dir});
        let port = free_port();
        let r = dispatch(
            "capture.start",
            &json!({"port": port, "host": "127.0.0.1"}),
            &ctx,
        );
        assert_eq!(r["ok"], json!(true), "resp={}", r);
        assert_eq!(r["result"]["ready"], json!(true), "resp={}", r);
        assert_eq!(r["result"]["mitm"], json!(false));
        assert!(Path::new(r["result"]["config"].as_str().unwrap()).is_file());
        let cap = Path::new(&dir).join("capture.json");
        assert!(cap.is_file());
        let status = dispatch("capture.status", &json!({}), &ctx);
        assert_eq!(status["result"]["unrestricted"], json!(true));
        // 真实经由代理发一个请求到本地上游
        let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let up = std::thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                use std::io::{Read, Write};
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        use std::io::{Read, Write};
        let req = format!(
            "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            up_port, up_port
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = c.read_to_end(&mut resp);
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
        let _ = up.join();
        let stop = dispatch("capture.stop", &json!({}), &ctx);
        assert_eq!(stop["ok"], json!(true), "resp={}", stop);
        assert_eq!(stop["result"]["stopped"], json!(true));
        assert_eq!(stop["result"]["entries"], json!(1));
        assert!(!cap.is_file());
        let again = dispatch("capture.stop", &json!({}), &ctx);
        assert_eq!(again["result"]["stopped"], json!(false));
        assert_eq!(again["result"]["reason"], json!("没有运行中的代理"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dispatch_capture_mitm_info() {
        let dir = tmp_dir("mitm");
        let ctx = json!({"runDir": dir});
        let r = dispatch("capture.mitm", &json!({}), &ctx);
        assert_eq!(r["ok"], json!(true), "resp={}", r);
        assert_eq!(r["result"]["mitmSupported"], json!(false));
        assert!(r["result"]["pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----"));
        let _ = fs::remove_dir_all(&dir);
    }
}
