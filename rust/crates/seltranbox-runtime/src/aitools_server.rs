//! SeltranBox v2.0 AI 工具服务器 —— `seltranbox/runtime/aitools/server.py` 的 Rust 移植。
//!
//! MCP stdio（一行一条 JSON-RPC）+ HTTP（手写 TcpListener HTTP/1.1）双入口。
//!   - GET  /health
//!   - GET  /tools?format=mcp|openai
//!   - GET  /session?sessionId=...
//!   - POST /invoke   {"name":"...", "arguments":{...}, "sessionId":"可选"}
//!   - POST /batch    {"calls":[...], "sessionId":"可选"}
//!   - POST /rpc      任意 MCP JSON-RPC 消息

use crate::aitools_dispatch;
use crate::aitools_spec::{
    to_mcp, to_openai, SERVER_NAME, SERVER_VERSION, TOOL_COUNT,
};
use crate::util;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

pub const PROTOCOL_VERSION: &str = "2024-11-05";

const INSTRUCTIONS: &str = "SeltranBox v2.0：无限制脚本匣引擎。script.exec 可直接跑一段 JS\
（net / crawler / capture / shell / files / storage / ui / device 全部可用），\
package.buildFromFiles 可直接自写并打包固定脚本包 .sbox。\
抓包支持本地代理 + HTTPS MITM/CA + 完整 HAR（含请求/响应头与完整正文，不脱敏不截断）。\
没有任何域名白名单、能力门禁、限额、脱敏或路径锁。";

fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn sid_key(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(x) if util::truthy(x) => util::vstr(x),
        _ => "default".to_string(),
    }
}

// --------------------------------------------------------------------------- //
// MCP JSON-RPC
// --------------------------------------------------------------------------- //

fn mcp_result(req_id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": req_id, "result": result})
}

fn mcp_error(req_id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": truncate_chars(message, 2000)}
    })
}

/// 处理一条 JSON-RPC 消息；通知类返回 None（不发响应）。
pub(crate) fn handle_rpc(msg: &Value) -> Option<Value> {
    if !msg.is_object() {
        return Some(mcp_error(Value::Null, -32600, "Invalid Request"));
    }
    let method_v = msg.get("method");
    let req_id = msg.get("id").cloned().unwrap_or(Value::Null);
    let id_present_non_null = msg.get("id").map(|v| !v.is_null()).unwrap_or(false);
    let method = method_v.and_then(|m| m.as_str());

    if !id_present_non_null {
        if let Some(m) = method {
            if m.starts_with("notifications/") {
                return None;
            }
        }
    }

    if method == Some("initialize") {
        return Some(mcp_result(
            req_id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": false},
                    "resources": {},
                    "prompts": {},
                },
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": INSTRUCTIONS,
            }),
        ));
    }
    if method == Some("ping") {
        return Some(mcp_result(req_id, json!({})));
    }
    if method == Some("shutdown") {
        return Some(mcp_result(req_id, json!({})));
    }
    if method == Some("tools/list") {
        return Some(mcp_result(req_id, to_mcp()));
    }
    if method == Some("tools/call") {
        let empty = json!({});
        let p = msg
            .get("params")
            .filter(|v| v.is_object())
            .unwrap_or(&empty);
        let name = match p.get("name") {
            Some(v) if util::truthy(v) => util::vstr(v),
            _ => String::new(),
        };
        let args = match p.get("arguments") {
            Some(v) if util::truthy(v) => v.clone(),
            _ => json!({}),
        };
        let sid_v = p
            .get("_meta")
            .and_then(|m| m.get("sessionId"))
            .cloned()
            .unwrap_or(Value::Null);
        let key = sid_key(Some(&sid_v));
        if !crate::aitools_spec::has_tool(&name) {
            let text = serde_json::to_string(&json!({
                "ok": false,
                "error": {"code": "E_UNKNOWN_TOOL", "message": name}
            }))
            .unwrap_or_default();
            return Some(mcp_result(
                req_id,
                json!({
                    "content": [{"type": "text", "text": text}],
                    "isError": true,
                }),
            ));
        }
        let r = aitools_dispatch::call(&name, &args, &key);
        let text = serde_json::to_string(&r).unwrap_or_else(|_| "{}".to_string());
        let is_err = !util::err_is_ok(&r);
        return Some(mcp_result(
            req_id,
            json!({
                "content": [{"type": "text", "text": text}],
                "isError": is_err,
            }),
        ));
    }
    if method == Some("resources/list") {
        return Some(mcp_result(req_id, json!({"resources": []})));
    }
    if method == Some("prompts/list") {
        return Some(mcp_result(req_id, json!({"prompts": []})));
    }
    let m = method_v.unwrap_or(&Value::Null);
    let msg = format!("Method not found: {}", util::vstr(m));
    Some(mcp_error(req_id, -32601, &msg))
}

/// MCP over stdio：一行一条 JSON-RPC，日志只写 stderr。
pub fn serve_stdio() {
    eprintln!(
        "[seltranbox-mcp] ready · {} tools · stdio · unrestricted",
        TOOL_COUNT
    );
    let _ = std::io::stderr().flush();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                let err = mcp_error(
                    Value::Null,
                    -32700,
                    &format!("Parse error: {}", e),
                );
                let s = serde_json::to_string(&err).unwrap_or_else(|_| "{}".to_string());
                let _ = writeln!(stdout, "{}", s);
                let _ = stdout.flush();
                continue;
            }
        };
        let is_batch = msg.is_array();
        let items: Vec<Value> = match &msg {
            Value::Array(a) => a.clone(),
            other => vec![other.clone()],
        };
        let mut out: Vec<Value> = Vec::new();
        for it in &items {
            let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handle_rpc(it)
            }));
            match handled {
                Ok(Some(r)) => out.push(r),
                Ok(None) => {}
                Err(_) => {
                    let id = if it.is_object() {
                        it.get("id").cloned().unwrap_or(Value::Null)
                    } else {
                        Value::Null
                    };
                    out.push(mcp_error(id, -32603, "Internal error: panic"));
                }
            }
        }
        if !out.is_empty() {
            let payload = if is_batch {
                Value::Array(out)
            } else {
                out.into_iter().next().unwrap_or(Value::Null)
            };
            let s = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
            let _ = writeln!(stdout, "{}", s);
            let _ = stdout.flush();
        }
    }
}

// --------------------------------------------------------------------------- //
// HTTP 服务（手写 HTTP/1.1）
// --------------------------------------------------------------------------- //

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_request(
    stream: &mut TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 8 * 1024 * 1024 {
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
        .unwrap_or(0);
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
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "OK",
    }
}

fn send_response(stream: &mut TcpStream, status: u16, obj: &Value, close: bool) {
    let body = serde_json::to_string(obj).unwrap_or_else(|_| "{}".to_string());
    let conn = if close { "Connection: close\r\n" } else { "" };
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n{}\r\n",
        reason_phrase(status),
        body.len(),
        conn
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
    if let Some(rest) = t
        .strip_prefix("http://")
        .or_else(|| t.strip_prefix("https://"))
    {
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

fn do_get(target: &str) -> (u16, Value) {
    let (path, q) = split_target(target);
    if path == "/health" {
        return (
            200,
            json!({
                "ok": true,
                "name": SERVER_NAME,
                "version": SERVER_VERSION,
                "tools": TOOL_COUNT,
                "unrestricted": true,
            }),
        );
    }
    if path == "/tools" {
        let fmt = q.get("format").cloned().unwrap_or_else(|| "mcp".to_string());
        let body = if fmt == "mcp" {
            to_mcp()
        } else {
            json!({"tools": to_openai()})
        };
        return (200, body);
    }
    if path == "/session" {
        let sid = q.get("sessionId").cloned().unwrap_or_default();
        let sess = aitools_dispatch::session_dict(&sid);
        return (200, json!({"ok": true, "session": sess}));
    }
    (404, json!({"ok": false, "error": "E_NOT_FOUND"}))
}

fn do_post(
    target: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> (u16, Value) {
    let (path, q) = split_target(target);
    let cl = headers
        .get("content-length")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let raw: Vec<u8> = if cl == 0 {
        b"{}".to_vec()
    } else {
        body.to_vec()
    };
    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(e) => {
            return (
                400,
                json!({"ok": false, "error": format!("E_BAD_JSON: {}", e)}),
            );
        }
    };
    let data: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                json!({"ok": false, "error": format!("E_BAD_JSON: {}", e)}),
            );
        }
    };

    let mut sid_val: Option<Value> = data
        .as_object()
        .and_then(|m| m.get("sessionId"))
        .cloned();
    let sid_truthy = sid_val.as_ref().map(util::truthy).unwrap_or(false);
    if !sid_truthy {
        sid_val = q.get("sessionId").map(|s| Value::String(s.clone()));
    }
    let key = sid_key(sid_val.as_ref());

    if path == "/invoke" {
        let name = match data.get("name") {
            Some(v) if util::truthy(v) => util::vstr(v),
            _ => String::new(),
        };
        let args = match data.get("arguments") {
            Some(v) if util::truthy(v) => v.clone(),
            _ => json!({}),
        };
        let r = aitools_dispatch::call(&name, &args, &key);
        return (200, r);
    }
    if path == "/batch" {
        let calls = match data.get("calls") {
            Some(v) if util::truthy(v) => v.clone(),
            _ => json!([]),
        };
        let results = aitools_dispatch::call_many(&calls, &key);
        return (
            200,
            json!({"ok": true, "sessionId": key, "results": results}),
        );
    }
    if path == "/rpc" {
        let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            handle_rpc(&data)
        })) {
            Ok(v) => v,
            Err(_) => Some(mcp_error(Value::Null, -32603, "Internal error: panic")),
        };
        return (200, r.unwrap_or_else(|| json!({"ok": true})));
    }
    (404, json!({"ok": false, "error": "E_NOT_FOUND"}))
}

fn route(method: &str, target: &str, headers: &HashMap<String, String>, body: &[u8]) -> (u16, Value) {
    if method.eq_ignore_ascii_case("OPTIONS") {
        return (200, json!({"ok": true}));
    }
    if method.eq_ignore_ascii_case("GET") {
        return do_get(target);
    }
    if method.eq_ignore_ascii_case("POST") {
        return do_post(target, headers, body);
    }
    (501, json!({"ok": false, "error": "E_UNSUPPORTED_METHOD"}))
}

fn handle_conn(mut stream: TcpStream) {
    // HTTP/1.1 长连接：一个连接可顺序处理多条请求（对齐 BaseHTTPRequestHandler）
    loop {
        let (method, target, headers, body) = match read_request(&mut stream) {
            Some(req) => req,
            None => break,
        };
        let close = headers
            .get("connection")
            .map(|v| v.to_ascii_lowercase().contains("close"))
            .unwrap_or(false);
        let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            route(&method, &target, &headers, &body)
        }));
        let (status, obj) = match resp {
            Ok(x) => x,
            Err(_) => (500, json!({"ok": false, "error": "E_INTERNAL"})),
        };
        send_response(&mut stream, status, &obj, close);
        if close {
            break;
        }
    }
}

fn parse_bind(bind: &str) -> (String, u16) {
    let s = if bind.is_empty() { "127.0.0.1:8765" } else { bind };
    if let Some((h, p)) = s.rsplit_once(':') {
        let host = if h.is_empty() {
            "127.0.0.1".to_string()
        } else {
            h.to_string()
        };
        let port = p.trim().parse::<u16>().unwrap_or(8765);
        return (host, port);
    }
    if let Ok(p) = s.trim().parse::<u16>() {
        return ("127.0.0.1".to_string(), p);
    }
    (s.to_string(), 8765)
}

/// 启动 HTTP 工具服务器（阻塞）。bind 可为 `"host:port"` / `"port"`。
pub fn serve_http(bind: &str) {
    let (host, port) = parse_bind(bind);
    let listener = match TcpListener::bind((host.as_str(), port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[ai] HTTP 工具服务器启动失败 {}:{}: {}", host, port, e);
            return;
        }
    };
    println!(
        "[ai] HTTP 工具服务器 http://{}:{}  · {} tools · unrestricted",
        host, port, TOOL_COUNT
    );
    println!("[ai] GET /tools?format=mcp|openai · POST /invoke · POST /batch · POST /rpc");
    let _ = std::io::stdout().flush();
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let _ = stream.set_nonblocking(false);
                std::thread::spawn(move || {
                    handle_conn(stream);
                });
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_initialize_ping_and_lists() {
        let init = handle_rpc(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
            .expect("initialize response");
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(init["result"]["serverInfo"]["name"], "seltranbox");
        assert_eq!(init["result"]["serverInfo"]["version"], "2.0.0");
        assert_eq!(init["result"]["capabilities"]["tools"]["listChanged"], false);

        let ping = handle_rpc(&json!({"jsonrpc": "2.0", "id": "p", "method": "ping"})).unwrap();
        assert_eq!(ping["result"], json!({}));

        let shutdown =
            handle_rpc(&json!({"jsonrpc": "2.0", "id": 2, "method": "shutdown"})).unwrap();
        assert_eq!(shutdown["result"], json!({}));

        let list = handle_rpc(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})).unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 55);

        let res =
            handle_rpc(&json!({"jsonrpc": "2.0", "id": 4, "method": "resources/list"})).unwrap();
        assert_eq!(res["result"], json!({"resources": []}));
        let pr =
            handle_rpc(&json!({"jsonrpc": "2.0", "id": 5, "method": "prompts/list"})).unwrap();
        assert_eq!(pr["result"], json!({"prompts": []}));

        // 通知无 id → 不响应
        assert!(handle_rpc(&json!({
            "jsonrpc": "2.0", "method": "notifications/initialized"
        }))
        .is_none());

        // 非对象 → -32600
        let bad = handle_rpc(&json!([1, 2, 3])).unwrap();
        assert_eq!(bad["error"]["code"], -32600);

        // 未知方法 → -32601
        let unk =
            handle_rpc(&json!({"jsonrpc": "2.0", "id": 9, "method": "foo/bar"})).unwrap();
        assert_eq!(unk["error"]["code"], -32601);
    }

    #[test]
    fn rpc_tools_call_unknown_and_known() {
        let unk = handle_rpc(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "no.such.tool", "arguments": {}}
        }))
        .unwrap();
        assert_eq!(unk["result"]["isError"], true);
        let text = unk["result"]["content"][0]["text"].as_str().unwrap();
        let inner: Value = serde_json::from_str(text).unwrap();
        assert_eq!(inner["ok"], false);
        assert_eq!(inner["error"]["code"], "E_UNKNOWN_TOOL");

        let ok = handle_rpc(&json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "tools.list", "arguments": {}, "_meta": {"sessionId": "rpc-test"}}
        }))
        .unwrap();
        assert_eq!(ok["result"]["isError"], false);
        let text = ok["result"]["content"][0]["text"].as_str().unwrap();
        let inner: Value = serde_json::from_str(text).unwrap();
        assert_eq!(inner["ok"], true);
        assert_eq!(inner["result"]["tools"].as_array().unwrap().len(), 55);
    }

    #[test]
    fn http_routes_shapes() {
        let (s, v) = do_get("/health");
        assert_eq!(s, 200);
        assert_eq!(v["ok"], true);
        assert_eq!(v["tools"], 55);

        let (s, v) = do_get("/tools?format=mcp");
        assert_eq!(s, 200);
        assert_eq!(v["tools"].as_array().unwrap().len(), 55);

        let (s, v) = do_get("/tools?format=openai");
        assert_eq!(s, 200);
        assert_eq!(v["tools"].as_array().unwrap().len(), 55);
        assert_eq!(v["tools"][0]["type"], "function");

        let (s, v) = do_get("/nope");
        assert_eq!(s, 404);
        assert_eq!(v["error"], "E_NOT_FOUND");

        let (s, _) = do_post("/invoke", &HashMap::new(), b"{}");
        assert_eq!(s, 200); // 空 body 按 {} 解析 → /invoke name="" → E_UNKNOWN_TOOL
        let mut bad_h = HashMap::new();
        bad_h.insert("content-length".to_string(), "8".to_string());
        let (s, v) = do_post("/invoke", &bad_h, b"not json");
        assert_eq!(s, 400);
        assert!(v["error"].as_str().unwrap().starts_with("E_BAD_JSON:"));

        // 显式 Content-Length 走 /rpc
        let mut h = HashMap::new();
        let body = br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
        h.insert("content-length".to_string(), body.len().to_string());
        let (s, v) = do_post("/rpc", &h, body);
        assert_eq!(s, 200);
        assert_eq!(v["result"], json!({}));
    }
}
