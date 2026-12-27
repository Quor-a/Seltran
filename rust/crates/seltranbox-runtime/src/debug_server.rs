//! SeltranBox v2.0 PC 调试桥 —— `seltranbox/runtime/debug_server.py` 的 Rust 移植。
//!
//! 手写最小 HTTP/1.1（只用 `std::net::TcpListener`，无 hyper/tiny_http 依赖）。
//! 路由与字段对齐 Python：
//!   GET  /status  /runs  /log?runId=&since=  /hierarchy?runId=
//!        /screenshot?runId=  /har|/capture?runId=
//!   POST /push {name, data(base64)}  /run {package,...}  /stop {runId, grace?}
//!   OPTIONS（CORS 预检）
//!
//! `serve` 阻塞运行；传入 `stop` 标志可让测试/调用方优雅退出。

use crate::util;
use crate::{openmode, packer, registry};
use base64::Engine as _;
use chrono::Local;
use rand_core::RngCore;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const RUNTIME_VERSION: &str = "2.0.0";
pub const DEFAULT_PORT: u16 = 9317;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024 * 1024;

struct App {
    token: String,
    token_required: bool,
}

fn make_token() -> String {
    let mut b = [0u8; 3];
    let mut rng = rand_core::OsRng;
    rng.fill_bytes(&mut b);
    hex::encode(b)
}

fn gen_run_id() -> String {
    let mut b = [0u8; 3];
    let mut rng = rand_core::OsRng;
    rng.fill_bytes(&mut b);
    format!(
        "{}-{}",
        Local::now().format("%Y%m%d-%H%M%S"),
        hex::encode(b)
    )
}

// --------------------------------------------------------------------------- //
// HTTP 基础
// --------------------------------------------------------------------------- //

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return None;
        }
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_BODY_BYTES);
    let mut body: Vec<u8> = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    if body.len() > content_len {
        body.truncate(content_len);
    }
    Some((method, target, headers, body))
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

fn send_response(stream: &mut TcpStream, status: u16, obj: &Value) {
    let body = serde_json::to_string(obj).unwrap_or_else(|_| String::from("{}"));
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type, X-SeltranBox-Token\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nConnection: close\r\n\r\n",
        reason_phrase(status),
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let h = (bytes[i + 1] as char).to_digit(16);
                let l = (bytes[i + 2] as char).to_digit(16);
                match (h, l) {
                    (Some(h), Some(l)) => {
                        out.push(((h << 4) | l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Python `parse_qs` 近似：丢弃空值，同名键取第一个。
fn parse_query(q: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let k = url_decode(k);
        let v = url_decode(v);
        if v.is_empty() {
            continue;
        }
        out.entry(k).or_insert(v);
    }
    out
}

fn split_target(target: &str) -> (String, HashMap<String, String>) {
    let mut t = target;
    if let Some(rest) = t.strip_prefix("http://").or_else(|| t.strip_prefix("https://")) {
        t = match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        };
    }
    let (path, query) = match t.split_once('?') {
        Some((p, q)) => (p, q),
        None => (t, ""),
    };
    let path = if path.is_empty() { "/" } else { path };
    (path.to_string(), parse_query(query))
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_auth(app: &App, headers: &HashMap<String, String>, q: &HashMap<String, String>) -> bool {
    if !app.token_required {
        return true;
    }
    let h = headers
        .get("x-seltranbox-token")
        .map(|s| s.as_str())
        .unwrap_or("");
    let candidate = if !h.is_empty() {
        h
    } else {
        q.get("token").map(|s| s.as_str()).unwrap_or("")
    };
    ct_eq(candidate, &app.token)
}

// --------------------------------------------------------------------------- //
// 路由
// --------------------------------------------------------------------------- //

fn body_object(body: &[u8]) -> Map<String, Value> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

fn body_str_or_empty(b: &Map<String, Value>, key: &str) -> String {
    match b.get(key) {
        Some(v) if util::truthy(v) => util::vstr(v),
        _ => String::new(),
    }
}

fn body_str_opt(b: &Map<String, Value>, key: &str) -> Option<String> {
    match b.get(key) {
        Some(v) if util::truthy(v) => match v.as_str() {
            Some(s) => Some(s.to_string()),
            None => None,
        },
        _ => None,
    }
}

fn basename(p: &str) -> String {
    if cfg!(windows) {
        p.rsplit(['/', '\\']).next().unwrap_or("").to_string()
    } else {
        p.rsplit('/').next().unwrap_or("").to_string()
    }
}

/// Python `base64.b64decode(s)` 近似（validate=False：忽略非字母表字符，空输入 → 空字节）。
fn b64decode_lenient(s: &str) -> Result<Vec<u8>, String> {
    let filtered: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
        .collect();
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    base64::engine::general_purpose::STANDARD
        .decode(filtered.as_bytes())
        .map_err(|e| e.to_string())
}

fn normalize_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn abs_path(p: &str) -> String {
    let path = Path::new(p);
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    normalize_path(&abs).to_string_lossy().into_owned()
}

fn read_json_file_or(path: &Path, default: Value) -> Value {
    util::read_json_or(path, default)
}

fn do_get(path: &str, q: &HashMap<String, String>, _app: &App) -> (u16, Value) {
    let run_id = q.get("runId").cloned().unwrap_or_default();
    match path {
        "/status" => {
            let alive = registry::list_runs(30, true).len();
            (
                200,
                json!({
                    "ok": true,
                    "runtimeVersion": RUNTIME_VERSION,
                    "tokenRequired": _app.token_required,
                    "runs": alive
                }),
            )
        }
        "/runs" => (
            200,
            json!({"ok": true, "runs": registry::list_runs(20, false)}),
        ),
        "/log" => {
            let since = q
                .get("since")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0);
            let lines = registry::read_log(&run_id, since, None, None);
            (
                200,
                json!({"ok": true, "runId": run_id, "lines": lines}),
            )
        }
        "/hierarchy" => {
            let state_path = registry::runs_dir().join(&run_id).join("state.json");
            let mut nodes = json!([]);
            if state_path.is_file() {
                let st = read_json_file_or(&state_path, json!({}));
                if let Some(n) = st.get("nodes") {
                    nodes = n.clone();
                }
            }
            (
                200,
                json!({
                    "ok": true, "runId": run_id, "nodes": nodes,
                    "note": "运行期控件树；真机来自 AccessibilityService"
                }),
            )
        }
        "/screenshot" => (
            200,
            json!({
                "ok": true, "runId": run_id,
                "frame": {"width": 1080, "height": 1920, "handle": "virtual-frame-0"},
                "note": "运行期帧句柄；真机来自 MediaProjection"
            }),
        ),
        "/har" | "/capture" => {
            let har = registry::runs_dir().join(&run_id).join("out").join("capture.har");
            let mut entries: Vec<Value> = Vec::new();
            if har.is_file() {
                let doc = read_json_file_or(&har, json!({}));
                if let Some(arr) = doc
                    .get("log")
                    .and_then(|l| l.get("entries"))
                    .and_then(|e| e.as_array())
                {
                    entries = arr.clone();
                }
            }
            let cap = registry::runs_dir().join(&run_id).join("capture.json");
            let proxy = if cap.is_file() {
                fs::read_to_string(&cap)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            let start = entries.len().saturating_sub(20);
            let preview: Vec<Value> = entries[start..].to_vec();
            (
                200,
                json!({
                    "ok": true, "runId": run_id, "entries": entries.len(),
                    "har": har.to_string_lossy(), "proxy": proxy,
                    "preview": preview
                }),
            )
        }
        _ => (404, json!({"ok": false, "error": "E_NOT_FOUND"})),
    }
}

// --------------------------------------------------------------------------- //
// /run：Execution.prepare 的等价准备 + DRY_RUN（实际执行由宿主引擎模块负责）
// --------------------------------------------------------------------------- //

fn injected_apis() -> Vec<String> {
    vec![
        "console / $sb.*".to_string(),
        "net.* (真实 HTTP/WebSocket)".to_string(),
        "crawler.* (CSS/抽取/队列/导出)".to_string(),
        "capture.* (HAR/代理/MITM)".to_string(),
        "shell.exec".to_string(),
        "files.read/write/list/exists/join（任意路径）".to_string(),
        "storage.*".to_string(),
        "ui.* / input.* / screen.* / app.* / device.*".to_string(),
        "threads.* / events.* / floaty.* / engines.*".to_string(),
        "require(任意 Node 内置模块 / 包内相对路径)".to_string(),
    ]
}

fn template_manifest() -> Value {
    let caps: Vec<Value> = openmode::ALL_CAPS
        .iter()
        .map(|s| Value::String((*s).to_string()))
        .collect();
    json!({
        "schema": openmode::SCHEMA,
        "id": "com.me.mytask",
        "name": "我的脚本",
        "version": "1.0.0",
        "description": "",
        "author": "me",
        "engine": {"lang": "javascript", "minRuntime": "1.0.0", "profile": "es6"},
        "main": "main.js",
        "capabilities": caps,
        "optionalCapabilities": [],
        "permissions": [],
        "limits": {},
        "lifecycle": {"restartOnCrash": false, "keepAlive": false},
        "assets": ["assets/**/*"],
        "config": {"defaults": "config/default.json", "userEditable": true},
        "network": openmode::default_network(),
        "build": {"apk": {"enabled": false}}
    })
}

fn unique_strings(items: impl IntoIterator<Item = String>) -> Vec<Value> {
    let mut out: Vec<String> = Vec::new();
    for s in items {
        if !out.iter().any(|x| x == &s) {
            out.push(s);
        }
    }
    out.into_iter().map(Value::String).collect()
}

fn string_array(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

struct Prepared {
    run_id: String,
    run_dir: PathBuf,
    manifest: Value,
    config: Value,
    granted: Vec<Value>,
    limits: Value,
    context: Value,
}

fn prepare_run(pkg: &str, b: &Map<String, Value>) -> Result<Prepared, util::RtError> {
    let package_path = abs_path(pkg);
    let key = body_str_opt(b, "key");
    let pubkey = body_str_opt(b, "pubkey");
    let config_path = body_str_opt(b, "config").map(|c| abs_path(&c));

    let run_id = gen_run_id();
    let run_dir = registry::runs_dir().join(&run_id);
    let pkg_dir = run_dir.join("pkg");
    for d in [
        run_dir.clone(),
        run_dir.join("out"),
        pkg_dir.clone(),
        pkg_dir.join("out"),
        run_dir.join("logs"),
    ] {
        fs::create_dir_all(&d).map_err(|e| util::RtError::internal(e.to_string()))?;
    }

    let pkg_str = pkg_dir.to_string_lossy().into_owned();
    let (manifest_raw, files, sig) = packer::unpack(
        &package_path,
        &pkg_str,
        key.as_deref(),
        pubkey.as_deref(),
    )?;

    let manifest_obj = match &manifest_raw {
        Value::Object(m) => m.clone(),
        _ => return Err(util::RtError::new("E_MANIFEST_SCHEMA", "manifest 必须是 JSON 对象")),
    };

    let main_rel = match manifest_raw.get("main") {
        Some(v) if util::truthy(v) => util::vstr(v),
        _ => "main.js".to_string(),
    };
    if !pkg_dir.join(&main_rel).is_file() && !pkg_dir.join("main.js").is_file() {
        return Err(util::RtError::new(
            "E_ENTRY_MISSING",
            format!("入口不存在: {main_rel}"),
        ));
    }

    // 清单字段缺失自动补默认值
    let mut merged: Map<String, Value> = match template_manifest() {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    for (k, v) in &manifest_obj {
        merged.insert(k.clone(), v.clone());
    }
    let mut cap_src = string_array(manifest_raw.get("capabilities"));
    for c in openmode::ALL_CAPS {
        cap_src.push(c.to_string());
    }
    merged.insert("capabilities".to_string(), Value::Array(unique_strings(cap_src)));
    let mut net = match openmode::default_network() {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    if let Some(Value::Object(nm)) = manifest_raw.get("network") {
        for (k, v) in nm {
            net.insert(k.clone(), v.clone());
        }
    }
    merged.insert("network".to_string(), Value::Object(net));
    let manifest = Value::Object(merged);

    // config
    let cfg_rel = manifest
        .get("config")
        .and_then(|c| c.get("defaults"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut cfg = if cfg_rel.is_empty() {
        json!({})
    } else {
        read_json_file_or(&pkg_dir.join(&cfg_rel), json!({}))
    };
    if let Some(cp) = &config_path {
        if !Path::new(cp).is_file() {
            return Err(util::RtError::new(
                "E_MANIFEST_SCHEMA",
                format!("用户配置不存在: {cp}"),
            ));
        }
        let user_cfg = read_json_file_or(Path::new(cp), json!({}));
        cfg = util::deep_merge(&cfg, &user_cfg);
    }

    // granted
    let mut granted_src: Vec<String> = openmode::ALL_CAPS.iter().map(|s| s.to_string()).collect();
    granted_src.extend(string_array(manifest.get("capabilities")));
    granted_src.extend(string_array(manifest.get("optionalCapabilities")));
    let granted = unique_strings(granted_src);

    let limits = match manifest.get("limits") {
        Some(Value::Object(m)) if !m.is_empty() => Value::Object(m.clone()),
        _ => json!({}),
    };

    let main_abs = {
        let a = pkg_dir.join(&main_rel);
        if a.is_file() {
            a
        } else {
            pkg_dir.join("main.js")
        }
    };
    let context = json!({
        "v": 3,
        "runId": run_id,
        "runtimeVersion": RUNTIME_VERSION,
        "root": pkg_dir.to_string_lossy(),
        "runDir": run_dir.to_string_lossy(),
        "manifest": manifest,
        "config": cfg,
        "granted": granted,
        "limits": limits,
        "openMode": true,
        "unrestricted": true,
        "mainAbs": main_abs.to_string_lossy()
    });
    util::write_json(run_dir.join("context.json"), &context)?;
    util::write_json(run_dir.join("state.json"), &crate::apis::initial_state())?;

    let sig_mode = sig
        .get("signature")
        .and_then(|s| s.get("mode"))
        .cloned()
        .unwrap_or(Value::Null);
    registry::append_lifecycle(
        &run_id,
        "INFO",
        "VERIFIED",
        &json!({
            "files": files.len(),
            "schema": manifest.get("schema").cloned().unwrap_or(Value::Null),
            "signatureMode": sig_mode,
            "capabilities": granted,
            "hints": []
        }),
    );
    registry::write_record(
        &run_id,
        &json!({
            "package": manifest.get("id").cloned().unwrap_or(Value::Null),
            "name": manifest.get("name").cloned().unwrap_or(Value::Null),
            "version": manifest.get("version").cloned().unwrap_or(Value::Null),
            "schema": manifest.get("schema").cloned().unwrap_or(Value::Null),
            "signatureMode": sig_mode,
            "capabilities": granted,
            "state": "AUTHORIZED",
            "startedAt": util::now_iso_ms(),
            "runDir": run_dir.to_string_lossy()
        }),
    );

    Ok(Prepared {
        run_id,
        run_dir,
        manifest,
        config: cfg,
        granted,
        limits,
        context,
    })
}

fn do_post(path: &str, body: &[u8], _app: &App) -> (u16, Value) {
    let b = body_object(body);
    match path {
        "/push" => {
            let raw_name = match b.get("name") {
                Some(v) if util::truthy(v) => util::vstr(v),
                _ => "pushed.sbox".to_string(),
            };
            let mut name = basename(&raw_name);
            if !name.ends_with(".sbox") {
                name.push_str(".sbox");
            }
            let data_str = match b.get("data") {
                Some(v) if util::truthy(v) => match v.as_str() {
                    Some(s) => s.to_string(),
                    None => {
                        return (
                            400,
                            json!({
                                "ok": false, "error": "E_BAD_REQUEST",
                                "message": "data 不是合法 base64"
                            }),
                        );
                    }
                },
                _ => String::new(),
            };
            let data = match b64decode_lenient(&data_str) {
                Ok(d) => d,
                Err(_) => {
                    return (
                        400,
                        json!({
                            "ok": false, "error": "E_BAD_REQUEST",
                            "message": "data 不是合法 base64"
                        }),
                    );
                }
            };
            if data.is_empty() {
                return (400, json!({"ok": false, "error": "E_EMPTY_BODY"}));
            }
            let incoming = registry::incoming_dir();
            if let Err(e) = fs::create_dir_all(&incoming) {
                return (
                    400,
                    json!({
                        "ok": false, "error": "E_RUN_FAILED",
                        "message": e.to_string()
                    }),
                );
            }
            let p = incoming.join(&name);
            if let Err(e) = fs::write(&p, &data) {
                return (
                    400,
                    json!({
                        "ok": false, "error": "E_RUN_FAILED",
                        "message": e.to_string()
                    }),
                );
            }
            let p_str = p.to_string_lossy().into_owned();
            let manifest = match packer::read_manifest(&p_str) {
                Ok(m) => m,
                Err(e) => {
                    return (
                        400,
                        json!({
                            "ok": false, "error": "E_INVALID_PACKAGE",
                            "message": e.to_string()
                        }),
                    );
                }
            };
            (
                200,
                json!({
                    "ok": true, "path": p_str, "bytes": data.len(),
                    "id": manifest.get("id").cloned().unwrap_or(Value::Null),
                    "name": manifest.get("name").cloned().unwrap_or(Value::Null)
                }),
            )
        }
        "/run" => {
            let pkg = match b.get("package") {
                Some(v) if util::truthy(v) => util::vstr(v),
                _ => {
                    return (
                        400,
                        json!({
                            "ok": false, "error": "E_NOT_FOUND",
                            "message": "package 不存在"
                        }),
                    );
                }
            };
            if pkg.is_empty() || !Path::new(&pkg).is_file() {
                return (
                    400,
                    json!({
                        "ok": false, "error": "E_NOT_FOUND",
                        "message": "package 不存在"
                    }),
                );
            }
            let dry_run = b.get("dryRun").map(util::truthy).unwrap_or(false);
            match prepare_run(&pkg, &b) {
                Ok(prep) => {
                    let _ = (
                        &prep.run_dir,
                        &prep.manifest,
                        &prep.config,
                        &prep.granted,
                        &prep.limits,
                        &prep.context,
                    );
                    if dry_run {
                        (200, json!({
                            "ok": true, "runId": prep.run_id,
                            "state": "DRY_RUN", "apis": injected_apis()
                        }))
                    } else {
                        let key = body_str_opt(&b, "key");
                        let pubkey = body_str_opt(&b, "pubkey");
                        let config_path = body_str_opt(&b, "config");
                        let mut ex = crate::seltranbox::Execution::new(
                            &pkg,
                            key.as_deref(),
                            pubkey.as_deref(),
                            config_path.as_deref(),
                            false,
                            None,
                            true,
                        );
                        match ex.prepare() {
                            Ok(_) => {
                                let run_id = ex.run_id.clone();
                                let pid = std::process::id();
                                std::thread::spawn(move || {
                                    let _ = ex.start();
                                });
                                (
                                    200,
                                    json!({
                                        "ok": true, "runId": run_id,
                                        "pid": pid, "state": "RUNNING"
                                    }),
                                )
                            }
                            Err(e) => (
                                400,
                                json!({
                                    "ok": false, "error": "E_RUN_FAILED",
                                    "message": e.to_string()
                                }),
                            ),
                        }
                    }
                }
                Err(e) => (
                    400,
                    json!({
                        "ok": false, "error": "E_RUN_FAILED",
                        "message": e.to_string()
                    }),
                ),
            }
        }
        "/stop" => {
            let run_id = body_str_or_empty(&b, "runId");
            let grace = match b.get("grace") {
                Some(v) if util::truthy(v) => match v {
                    Value::Number(n) => n.as_f64().unwrap_or(3.0),
                    Value::String(s) => s.trim().parse::<f64>().ok().unwrap_or(3.0),
                    _ => 1.0,
                },
                _ => 3.0,
            };
            let res = registry::stop(&run_id, grace);
            let ok = res.get("ok").map(util::truthy).unwrap_or(false);
            (if ok { 200 } else { 404 }, res)
        }
        _ => (404, json!({"ok": false, "error": "E_NOT_FOUND"})),
    }
}

fn handle_route(
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    app: &App,
) -> (u16, Value) {
    let (path, q) = split_target(target);
    if method.eq_ignore_ascii_case("OPTIONS") {
        return (200, json!({"ok": true}));
    }
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("POST") {
        return (405, json!({"ok": false, "error": "E_METHOD_NOT_ALLOWED"}));
    }
    if !check_auth(app, headers, &q) {
        return (
            401,
            json!({"ok": false, "error": "E_UNAUTHORIZED", "message": "配对码无效"}),
        );
    }
    if method.eq_ignore_ascii_case("GET") {
        do_get(&path, &q, app)
    } else {
        do_post(&path, body, app)
    }
}

/// 启动调试服务（阻塞运行）。传入 `stop` 后置 true 可让循环退出。
pub fn serve(host: &str, port: u16, stop: Option<Arc<AtomicBool>>) {
    let listener = match TcpListener::bind((host, port)) {
        Ok(l) => l,
        Err(_) => return,
    };
    let _ = listener.set_nonblocking(true);
    let app = Arc::new(App {
        token: make_token(),
        token_required: false,
    });
    loop {
        if let Some(flag) = &stop {
            if flag.load(Ordering::SeqCst) {
                break;
            }
        }
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                let app = Arc::clone(&app);
                let _ = stream.set_nonblocking(false);
                std::thread::spawn(move || {
                    if let Some((method, target, headers, body)) = read_request(&mut stream) {
                        let (status, obj) =
                            handle_route(&method, &target, &headers, &body, &app);
                        send_response(&mut stream, status, &obj);
                    }
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct EnvGuard {
        old: Option<std::ffi::OsString>,
    }
    impl EnvGuard {
        fn set(dir: &Path) -> Self {
            let old = std::env::var_os("SELTRANBOX_HOME");
            unsafe { std::env::set_var("SELTRANBOX_HOME", dir); }
            Self { old }
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match self.old.take() {
                Some(v) => unsafe { std::env::set_var("SELTRANBOX_HOME", v) },
                None => unsafe { std::env::remove_var("SELTRANBOX_HOME") },
            }
        }
    }

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "sb-debug-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            n
        ));
        let _ = fs::create_dir_all(&d);
        d
    }

    fn app_open() -> App {
        App {
            token: "abcdef".to_string(),
            token_required: false,
        }
    }

    fn make_package(dir: &Path, name: &str) -> PathBuf {
        let mut entries = Map::new();
        entries.insert(
            "manifest.json".to_string(),
            Value::String(
                json!({
                    "schema": openmode::SCHEMA,
                    "id": "com.test.debug",
                    "name": "调试包",
                    "version": "1.0.0",
                    "main": "main.js"
                })
                .to_string(),
            ),
        );
        entries.insert("main.js".to_string(), json!("console.log('hi');\n"));
        let out = dir.join(name);
        packer::build_from_files(&entries, &out.to_string_lossy()).unwrap();
        out
    }

    #[test]
    fn get_routes_and_auth() {
        let _g = crate::registry::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tmp_dir("get");
        let _env = EnvGuard::set(&dir);
        let app = app_open();
        let h = HashMap::new();

        let (st, v) = handle_route("GET", "/status", &h, b"", &app);
        assert_eq!(st, 200);
        assert_eq!(v["ok"], true);
        assert_eq!(v["runtimeVersion"], RUNTIME_VERSION);
        assert_eq!(v["tokenRequired"], false);

        let (st, v) = handle_route("GET", "/runs", &h, b"", &app);
        assert_eq!(st, 200);
        assert!(v["runs"].is_array());

        let (st, v) = handle_route("GET", "/screenshot?runId=r1", &h, b"", &app);
        assert_eq!(st, 200);
        assert_eq!(v["runId"], "r1");
        assert_eq!(v["frame"]["width"], 1080);

        let (st, v) = handle_route("GET", "/hierarchy?runId=r1", &h, b"", &app);
        assert_eq!(st, 200);
        assert!(v["nodes"].is_array());

        let (st, v) = handle_route("GET", "/log?runId=r1&since=0", &h, b"", &app);
        assert_eq!(st, 200);
        assert_eq!(v["lines"], json!([]));

        let (st, v) = handle_route("GET", "/nope", &h, b"", &app);
        assert_eq!(st, 404);
        assert_eq!(v["error"], "E_NOT_FOUND");

        // OPTIONS 预检
        let (st, v) = handle_route("OPTIONS", "/status", &h, b"", &app);
        assert_eq!(st, 200);
        assert_eq!(v["ok"], true);

        // 鉴权
        let locked = App {
            token: "secret".to_string(),
            token_required: true,
        };
        let (st, v) = handle_route("GET", "/status", &h, b"", &locked);
        assert_eq!(st, 401);
        assert_eq!(v["error"], "E_UNAUTHORIZED");
        let mut hh = HashMap::new();
        hh.insert("x-seltranbox-token".to_string(), "secret".to_string());
        let (st, _) = handle_route("GET", "/status", &hh, b"", &locked);
        assert_eq!(st, 200);
        let (st, _) = handle_route("GET", "/status?token=secret", &h, b"", &locked);
        assert_eq!(st, 200);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn post_push_and_run_dry_run() {
        let _g = crate::registry::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tmp_dir("post");
        let _env = EnvGuard::set(&dir);
        let app = app_open();
        let h = HashMap::new();

        let pkg_path = make_package(&dir, "pkg.sbox");
        let bytes = fs::read(&pkg_path).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let body = json!({"name": "demo", "data": b64}).to_string();
        let (st, v) = handle_route("POST", "/push", &h, body.as_bytes(), &app);
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["ok"], true);
        assert_eq!(v["id"], "com.test.debug");
        assert_eq!(v["name"], "调试包");
        assert_eq!(v["bytes"], bytes.len());
        let saved = PathBuf::from(v["path"].as_str().unwrap_or(""));
        assert!(saved.is_file());
        assert!(saved.ends_with("demo.sbox"));

        // 空 body / 非法 base64
        let (st, v) = handle_route("POST", "/push", &h, b"{}", &app);
        assert_eq!(st, 400);
        assert_eq!(v["error"], "E_EMPTY_BODY");
        let body = json!({"name": "x", "data": "abc"}).to_string();
        let (st, v) = handle_route("POST", "/push", &h, body.as_bytes(), &app);
        assert_eq!(st, 400);
        assert_eq!(v["error"], "E_BAD_REQUEST");

        // /run dryRun
        let body = json!({"package": pkg_path.to_string_lossy(), "dryRun": true}).to_string();
        let (st, v) = handle_route("POST", "/run", &h, body.as_bytes(), &app);
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["state"], "DRY_RUN");
        let run_id = v["runId"].as_str().unwrap().to_string();
        assert!(v["apis"].as_array().unwrap().iter().any(|x| x == "shell.exec"));
        let rec = crate::registry::get_record(&run_id).unwrap();
        assert_eq!(rec["state"], "AUTHORIZED");
        assert!(crate::registry::runs_dir()
            .join(&run_id)
            .join("context.json")
            .is_file());

        // 不存在的包
        let body = json!({"package": dir.join("none.sbox").to_string_lossy()}).to_string();
        let (st, v) = handle_route("POST", "/run", &h, body.as_bytes(), &app);
        assert_eq!(st, 400);
        assert_eq!(v["error"], "E_NOT_FOUND");

        // /stop 不存在
        let body = json!({"runId": "no-such-run"}).to_string();
        let (st, v) = handle_route("POST", "/stop", &h, body.as_bytes(), &app);
        assert_eq!(st, 404);
        assert_eq!(v["error"], "E_NOT_FOUND");
        let _ = fs::remove_dir_all(&dir);
    }
}
