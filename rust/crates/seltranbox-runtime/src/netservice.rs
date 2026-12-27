//! SeltranBox 网络能力核心（`seltranbox/runtime/netservice.py` 的 Rust 逐函数移植）。
//!
//! 覆盖：超时换算、HAR 1.2 录制、HTTP 客户端、HTML 解析/抽取（select/extract/links/
//! table/to_html_text/regex_all）、队列爬取、导出、HAR 摘要、本地 HTTP 代理
//! （HTTP 转发 + HTTPS CONNECT 隧道 + 可选 MITM 入口）。

use crate::util::{truthy, vstr, RtError, RtResult};
use base64::Engine as _;
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const UA_DEFAULT: &str = "SeltranBox/2.0 (unrestricted script engine)";

pub const DEFAULT_REQUEST_TIMEOUT_MS: f64 = 120_000.0;
pub const DEFAULT_MAX_REDIRECTS: i64 = 50;

/// 毫秒 → 秒。超大值（UNLIMITED 的 2**62）或非正数视为「不限时」返回 None。
/// 绝不把超大值直接交给 reqwest / 系统超时（Windows time_t 会溢出）。
pub fn timeout_seconds(ms: Option<f64>, default_ms: f64) -> Option<f64> {
    let raw = match ms {
        Some(v) if v.is_finite() => v,
        _ => default_ms,
    };
    let v = raw / 1000.0;
    if !v.is_finite() || v <= 0.0 || v > 86400.0 * 365.0 {
        None
    } else {
        Some(v)
    }
}

pub fn json_num(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

/// Python `timeout_seconds(timeout_ms, default=default_ms)` 的 JSON 入参版本。
pub fn timeout_seconds_json(ms: Option<&Value>, default_ms: f64) -> Option<f64> {
    let raw = match ms {
        None | Some(Value::Null) => None,
        Some(v) => json_num(Some(v)),
    };
    timeout_seconds(raw, default_ms)
}

/// 当前 UTC 时间 ISO-8601（毫秒精度，`+00:00`），对齐 Python `_now()`。
pub fn now_utc_ms() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false)
}

/// 截断到最多 `n` 个字符（Python `s[:n]`）。
pub fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// 解析 URL 主机名（要求绝对 http/https URL），对齐 Python `_host_of`。
pub fn host_of(url: &str) -> RtResult<String> {
    let u = reqwest::Url::parse(url).map_err(|_| bad_url_err(url))?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err(bad_url_err(url));
    }
    let host = u.host_str().map(|h| h.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase());
    match host {
        Some(h) if !h.is_empty() => Ok(h),
        _ => Err(bad_url_err(url)),
    }
}

fn bad_url_err(url: &str) -> RtError {
    RtError::new(
        "E_BAD_URL",
        format!("需要绝对 http/https URL: {}", truncate_chars(url, 120)),
    )
}

/// 兼容旧调用点：恒定 True。
pub fn host_allowed(_host: &str, _allow_hosts: &[String]) -> bool {
    true
}

/// 完整保留所有头（含 Authorization / Cookie / Set-Cookie），不截断。
pub fn redact_headers(headers: &[(String, String)]) -> Value {
    headers_to_obj(headers)
}

pub fn headers_to_obj(headers: &[(String, String)]) -> Value {
    let mut m = Map::new();
    for (k, v) in headers {
        m.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(m)
}

pub fn value_to_headers(v: &Value) -> Vec<(String, String)> {
    match v {
        Value::Object(m) => m.iter().map(|(k, val)| (k.clone(), vstr(val))).collect(),
        Value::Array(a) => a
            .iter()
            .filter_map(|item| match item {
                Value::Array(pair) if pair.len() >= 2 => {
                    Some((vstr(&pair[0]), vstr(&pair[1])))
                }
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

/// HAR 完整正文：`text` 全文 + `base64` 保真二进制 + 精确字节数。
pub fn redact_body(body: &[u8]) -> Value {
    let text = String::from_utf8_lossy(body).to_string();
    json!({
        "size": body.len(),
        "text": text,
        "base64": base64::engine::general_purpose::STANDARD.encode(body),
        "mimeType": "application/octet-stream",
    })
}

/// 运行策略（恒定全开放，仅承载超时/目录/HAR 路径等配置）。
#[derive(Clone, Debug)]
pub struct Policy {
    pub allow_hosts: Vec<String>,
    pub respect_robots: bool,
    pub user_agent: String,
    pub follow_redirects: bool,
    pub limits: Value,
    pub run_dir: String,
    pub self_capture: bool,
    pub har_path: String,
    pub open_mode: bool,
    pub redact: bool,
    pub mitm: bool,
}

impl Policy {
    pub fn from_context(ctx: &Value) -> Policy {
        let default_net = crate::openmode::default_network();
        let mut net = match default_net {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        if let Some(Value::Object(nm)) = ctx.get("manifest").and_then(|m| m.get("network")) {
            for (k, v) in nm {
                net.insert(k.clone(), v.clone());
            }
        }
        let mut lim = Map::new();
        lim.insert(
            "requestTimeoutMs".into(),
            json!(DEFAULT_REQUEST_TIMEOUT_MS as i64),
        );
        lim.insert("maxRedirects".into(), json!(DEFAULT_MAX_REDIRECTS));
        if let Some(Value::Object(lm)) = ctx.get("limits") {
            for (k, v) in lm {
                lim.insert(k.clone(), v.clone());
            }
        }
        let run_dir = match ctx.get("runDir") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            _ => String::new(),
        };
        let net_har = net.get("har").filter(|v| truthy(v)).map(vstr);
        let har_path = if !run_dir.is_empty() {
            match net_har {
                Some(h) if !h.is_empty() => h,
                _ => Path::new(&run_dir)
                    .join("out")
                    .join("capture.har")
                    .to_string_lossy()
                    .to_string(),
            }
        } else {
            match net_har {
                Some(h) if !h.is_empty() => h,
                _ => "capture.har".to_string(),
            }
        };
        let allow_hosts = match net.get("allowHosts") {
            Some(Value::Array(a)) if !a.is_empty() => {
                a.iter().map(vstr).collect::<Vec<String>>()
            }
            _ => vec!["*".to_string()],
        };
        let user_agent = match net.get("userAgent") {
            Some(v) if truthy(v) => vstr(v),
            _ => UA_DEFAULT.to_string(),
        };
        let follow_redirects = match net.get("followRedirects") {
            Some(v) => truthy(v),
            None => true,
        };
        let self_capture = match net.get("selfCapture") {
            Some(v) => truthy(v),
            None => true,
        };
        let mitm = match net.get("mitm") {
            Some(v) => truthy(v),
            None => false,
        };
        Policy {
            allow_hosts,
            respect_robots: false,
            user_agent,
            follow_redirects,
            limits: Value::Object(lim),
            run_dir,
            self_capture,
            har_path,
            open_mode: true,
            redact: false,
            mitm,
        }
    }

    pub fn check_url(&self, url: &str) -> RtResult<String> {
        host_of(url)
    }

    pub fn check_cap(&self, _ctx: &Value, _cap: &str) {}

    pub fn limit_timeout_ms(&self) -> f64 {
        self.limits
            .get("requestTimeoutMs")
            .and_then(|v| {
                if truthy(v) {
                    json_num(Some(v))
                } else {
                    None
                }
            })
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS)
    }
}

/// 只做计数统计，绝不拦截请求。
pub struct Budget {
    pub path: String,
    lock: Mutex<()>,
}

impl Budget {
    pub fn new(policy: &Policy) -> Budget {
        let path = if policy.run_dir.is_empty() {
            String::new()
        } else {
            Path::new(&policy.run_dir)
                .join("net_budget.json")
                .to_string_lossy()
                .to_string()
        };
        Budget {
            path,
            lock: Mutex::new(()),
        }
    }

    fn load(&self) -> Value {
        if !self.path.is_empty() && Path::new(&self.path).is_file() {
            if let Ok(s) = fs::read_to_string(&self.path) {
                if let Ok(v) = serde_json::from_str::<Value>(&s) {
                    if v.is_object() {
                        return v;
                    }
                }
            }
        }
        json!({"requests": 0, "bytes": 0})
    }

    fn save(&self, d: &Value) {
        if self.path.is_empty() {
            return;
        }
        if let Some(parent) = Path::new(&self.path).parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(s) = serde_json::to_string(d) {
            let _ = fs::write(&self.path, s);
        }
    }

    pub fn commit(&self, n_bytes: usize) {
        let _g = self.lock.lock();
        let mut d = self.load();
        let req = d.get("requests").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
        let byt = d.get("bytes").and_then(|v| v.as_i64()).unwrap_or(0) + n_bytes as i64;
        if let Value::Object(ref mut m) = d {
            m.insert("requests".into(), json!(req));
            m.insert("bytes".into(), json!(byt));
        }
        self.save(&d);
    }
}

// --------------------------------------------------------------------------- //
// HAR 录制（完整保真）
// --------------------------------------------------------------------------- //

fn decode_percent(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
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
                        out.push((h * 16 + l) as u8);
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
    String::from_utf8_lossy(&out).to_string()
}

/// 等价 `urllib.parse.parse_qsl(query)`（默认 keep_blank_values=False）。
pub fn parse_qsl(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if query.is_empty() {
        return out;
    }
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        if v.is_empty() {
            continue;
        }
        out.push((decode_percent(k), decode_percent(v)));
    }
    out
}

fn parse_cookies(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for part in raw.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn parse_hostport(hp: &str) -> (Option<String>, Option<u16>) {
    if hp.is_empty() {
        return (None, None);
    }
    if let Some(rest) = hp.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let after = &rest[end + 1..];
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            return (
                if host.is_empty() {
                    None
                } else {
                    Some(host.to_ascii_lowercase())
                },
                port,
            );
        }
    }
    let (h, port) = match hp.rfind(':') {
        Some(i) if !hp[i + 1..].is_empty() && hp[i + 1..].chars().all(|c| c.is_ascii_digit()) => {
            (&hp[..i], hp[i + 1..].parse::<u16>().ok())
        }
        _ => (hp, None),
    };
    (
        if h.is_empty() {
            None
        } else {
            Some(h.to_ascii_lowercase())
        },
        port,
    )
}

/// 手写 URL 拆分：(scheme, hostname, path, query)，语义近似 Python `urlparse`。
fn url_parts(url: &str) -> (String, Option<String>, String, String) {
    let (scheme, rest) = match url.find("://") {
        Some(i) => (url[..i].to_ascii_lowercase(), &url[i + 3..]),
        None => (String::new(), url),
    };
    let auth_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let (host, _port) = parse_hostport(hostport);
    let tail = &rest[auth_end..];
    let nofrag = tail.split('#').next().unwrap_or("");
    let (path, query) = match nofrag.find('?') {
        Some(i) => (&nofrag[..i], &nofrag[i + 1..]),
        None => (nofrag, ""),
    };
    (scheme, host, path.to_string(), query.to_string())
}

fn url_netloc(url: &str) -> String {
    let rest = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    rest[..end].to_string()
}

fn find_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    header_get(headers, name)
}

pub struct HarRecorder {
    pub path: String,
    pub entries: Vec<Value>,
}

impl HarRecorder {
    pub fn new(path: &str) -> HarRecorder {
        let mut entries = Vec::new();
        if !path.is_empty() && Path::new(path).is_file() {
            if let Ok(s) = fs::read_to_string(path) {
                if let Ok(v) = serde_json::from_str::<Value>(&s) {
                    if let Some(Value::Array(a)) = v.get("log").and_then(|l| l.get("entries")) {
                        entries = a.clone();
                    }
                }
            }
        }
        HarRecorder {
            path: path.to_string(),
            entries,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &mut self,
        method: &str,
        url: &str,
        status: i64,
        req_headers: &[(String, String)],
        resp_headers: &[(String, String)],
        req_body: &[u8],
        resp_body: &[u8],
        started: &str,
        duration_ms: i64,
        note: &str,
        tunnel: bool,
        reason: &str,
    ) {
        let (scheme, host, path, query) = url_parts(url);
        let started_dt = if started.is_empty() {
            now_utc_ms()
        } else {
            started.to_string()
        };
        let req_headers_json: Vec<Value> = req_headers
            .iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect();
        let resp_headers_json: Vec<Value> = resp_headers
            .iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect();
        let query_string: Vec<Value> = parse_qsl(&query)
            .into_iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect();
        let cookie_raw = req_headers
            .iter()
            .find(|(k, _)| k == "Cookie")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let cookies: Vec<Value> = parse_cookies(&cookie_raw)
            .into_iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect();
        let redirect_url = find_header_ci(resp_headers, "Location").unwrap_or("");
        let host_val = match host {
            Some(h) => Value::String(h),
            None => Value::Null,
        };
        let entry = json!({
            "startedDateTime": started_dt,
            "time": duration_ms,
            "request": {
                "method": method,
                "url": url,
                "httpVersion": "HTTP/1.1",
                "headers": req_headers_json,
                "headersMap": redact_headers(req_headers),
                "queryString": query_string,
                "cookies": cookies,
                "postData": if !req_body.is_empty() { redact_body(req_body) } else { Value::Null },
            },
            "response": {
                "status": status,
                "statusText": reason,
                "httpVersion": "HTTP/1.1",
                "headers": resp_headers_json,
                "headersMap": redact_headers(resp_headers),
                "cookies": [],
                "redirectURL": redirect_url,
                "content": if !resp_body.is_empty() && !tunnel { redact_body(resp_body) } else { Value::Null },
            },
            "cache": {},
            "timings": {"send": 0, "wait": duration_ms, "receive": 0},
            "_seltranbox": {
                "note": note,
                "tunnel": tunnel,
                "host": host_val,
                "path": if path.is_empty() { "/".to_string() } else { path },
                "scheme": scheme,
            },
        });
        self.entries.push(entry);
    }

    /// 写 HAR 1.2 文件，返回写入路径（path 为空时返回 None）。
    pub fn save(&self) -> RtResult<Option<String>> {
        if self.path.is_empty() {
            return Ok(None);
        }
        let p = Path::new(&self.path);
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let doc = json!({
            "log": {
                "version": "1.2",
                "creator": {"name": "SeltranBox", "version": "2.0.0"},
                "pages": [],
                "entries": self.entries,
            }
        });
        let s = serde_json::to_string_pretty(&doc).map_err(|e| RtError::internal(e.to_string()))?;
        fs::write(p, s)?;
        Ok(Some(self.path.clone()))
    }

    pub fn summary(&self) -> Value {
        let mut hosts: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for e in &self.entries {
            let h = e
                .get("_seltranbox")
                .and_then(|x| x.get("host"))
                .and_then(|h| h.as_str())
                .unwrap_or("");
            if seen.insert(h.to_string()) {
                hosts.push(h.to_string());
            }
        }
        hosts.sort();
        let bytes = if !self.path.is_empty() && Path::new(&self.path).is_file() {
            fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        json!({
            "entries": self.entries.len(),
            "hosts": hosts,
            "path": self.path,
            "bytes": bytes,
        })
    }

    pub fn clear(&mut self) -> RtResult<()> {
        self.entries.clear();
        let _ = self.save()?;
        Ok(())
    }
}

// --------------------------------------------------------------------------- //
// HTTP 客户端（真实请求，完整响应）
// --------------------------------------------------------------------------- //

/// `RequestOpts` 对齐 Python `NetClient.request` 的关键字参数。
#[derive(Clone, Default)]
pub struct RequestOpts {
    pub headers: Option<Value>,
    /// 原始请求体字节。
    pub body: Option<Vec<u8>>,
    /// 用于 HAR 记录的请求体字节（不设置时按 body/json_body 推导）。
    pub har_body: Option<Vec<u8>>,
    pub json_body: Option<Value>,
    pub params: Option<Value>,
    pub timeout_ms: Option<Value>,
    pub verify: Option<bool>,
    pub allow_redirects: Option<bool>,
    pub cookies: Option<Value>,
    pub auth: Option<(String, String)>,
    pub proxies: Option<Value>,
    pub cap: String,
}

/// 将 JSON `body` 转字节：字符串→UTF-8、数字数组→原始字节、对象→表单 urlencode。
pub fn encode_body_value(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.as_bytes().to_vec()),
        Value::Array(a) => {
            if a.iter().all(|x| x.is_number()) {
                Some(
                    a.iter()
                        .filter_map(|x| x.as_u64().map(|n| n as u8))
                        .collect(),
                )
            } else {
                Some(serde_json::to_vec(v).unwrap_or_default())
            }
        }
        Value::Object(m) => Some(form_encode(m).into_bytes()),
        other => Some(vstr(other).into_bytes()),
    }
}

pub fn form_encode(m: &Map<String, Value>) -> String {
    let mut parts = Vec::new();
    for (k, v) in m {
        parts.push(format!(
            "{}={}",
            form_escape(k),
            form_escape(&vstr(v))
        ));
    }
    parts.join("&")
}

fn form_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn parse_set_cookies(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("set-cookie") {
            let first = v.split(';').next().unwrap_or("");
            if let Some((name, val)) = first.split_once('=') {
                out.push((name.trim().to_string(), val.trim().to_string()));
            }
        }
    }
    out
}

fn charset_of(headers: &[(String, String)]) -> Option<String> {
    let ct = header_get(headers, "content-type")?;
    let lower = ct.to_ascii_lowercase();
    if let Some(idx) = lower.find("charset=") {
        let after = &ct[idx + 8..];
        let val = after
            .split([';', ' ', '\t'])
            .next()
            .unwrap_or("")
            .trim_matches('"')
            .trim();
        if !val.is_empty() {
            return Some(val.to_string());
        }
    }
    if lower.contains("text/") {
        return Some("ISO-8859-1".to_string());
    }
    if lower.contains("application/json") {
        return Some("utf-8".to_string());
    }
    None
}

fn decode_text(raw: &[u8], encoding: Option<&str>) -> String {
    let enc = encoding.unwrap_or("utf-8").to_ascii_lowercase();
    if enc == "utf-8" || enc == "utf8" || enc == "us-ascii" || enc == "ascii" {
        return String::from_utf8_lossy(raw).to_string();
    }
    if enc == "iso-8859-1" || enc == "latin-1" || enc == "latin1" || enc == "windows-1252" {
        return raw.iter().map(|&b| b as char).collect();
    }
    String::from_utf8_lossy(raw).to_string()
}

pub struct NetClient {
    pub p: Policy,
    pub ctx: Value,
    pub budget: Budget,
    pub har: HarRecorder,
    cookie_jar: HashMap<String, String>,
}

impl NetClient {
    pub fn new(policy: Policy, ctx: &Value) -> NetClient {
        let har = if policy.self_capture {
            HarRecorder::new(&policy.har_path)
        } else {
            HarRecorder::new("")
        };
        let budget = Budget::new(&policy);
        NetClient {
            p: policy,
            ctx: ctx.clone(),
            budget,
            har,
            cookie_jar: HashMap::new(),
        }
    }

    pub fn fetch(&mut self, url: &str, timeout_ms: Option<&Value>) -> RtResult<Value> {
        self.request(
            "GET",
            url,
            RequestOpts {
                timeout_ms: timeout_ms.cloned(),
                ..Default::default()
            },
        )
    }

    pub fn request(&mut self, method: &str, url: &str, opts: RequestOpts) -> RtResult<Value> {
        let method_u = if method.trim().is_empty() {
            "GET".to_string()
        } else {
            method.to_ascii_uppercase()
        };
        let default_ms = self.p.limit_timeout_ms();
        let timeout = timeout_seconds_json(opts.timeout_ms.as_ref(), default_ms);
        let started = now_utc_ms();
        let t0 = Instant::now();
        let verify = opts.verify.unwrap_or(true);
        let allow_redirects = opts.allow_redirects.unwrap_or(self.p.follow_redirects);

        if opts.body.is_some() && opts.json_body.is_some() {
            return Err(RtError::new(
                "E_NETWORK",
                format!(
                    "{} {} 失败: body 与 json 不能同时提供",
                    method_u,
                    truncate_chars(url, 120)
                ),
            ));
        }

        let net_err = |e: String| -> RtError {
            RtError::new(
                "E_NETWORK",
                format!(
                    "{} {} 失败: {}",
                    method_u,
                    truncate_chars(url, 120),
                    truncate_chars(&e, 300)
                ),
            )
        };

        let orig_headers = value_to_headers(opts.headers.as_ref().unwrap_or(&Value::Null));
        let mut headers = orig_headers.clone();
        if !has_header(&headers, "user-agent") {
            headers.push(("User-Agent".into(), self.p.user_agent.clone()));
        }
        if !has_header(&headers, "accept") {
            headers.push(("Accept".into(), "*/*".into()));
        }

        // cookies：已有 Cookie 头 + session jar + 显式 cookies 参数
        let mut cookie_pairs: Vec<(String, String)> = Vec::new();
        let set_cookie = |pairs: &mut Vec<(String, String)>, k: String, v: String| {
            if let Some(existing) = pairs.iter_mut().find(|(n, _)| *n == k) {
                existing.1 = v;
            } else {
                pairs.push((k, v));
            }
        };
        if let Some(raw) = header_get(&headers, "cookie") {
            for (k, v) in parse_cookies(raw) {
                set_cookie(&mut cookie_pairs, k, v);
            }
        }
        let mut jar_pairs: Vec<(String, String)> = self
            .cookie_jar
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        jar_pairs.sort();
        for (k, v) in jar_pairs {
            set_cookie(&mut cookie_pairs, k, v);
        }
        if let Some(Value::Object(cm)) = &opts.cookies {
            for (k, v) in cm {
                set_cookie(&mut cookie_pairs, k.clone(), vstr(v));
            }
        }
        if !cookie_pairs.is_empty() {
            let merged = cookie_pairs
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect::<Vec<_>>()
                .join("; ");
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
            headers.push(("Cookie".into(), merged));
        }

        if let Some((user, pass)) = &opts.auth {
            if !has_header(&headers, "authorization") {
                let token = base64::engine::general_purpose::STANDARD
                    .encode(format!("{}:{}", user, pass).as_bytes());
                headers.push(("Authorization".into(), format!("Basic {}", token)));
            }
        }

        let mut parsed_url = reqwest::Url::parse(url).map_err(|e| net_err(e.to_string()))?;
        if let Some(Value::Object(pm)) = &opts.params {
            if !pm.is_empty() {
                let mut qp = parsed_url.query_pairs_mut();
                for (k, v) in pm {
                    qp.append_pair(k, &vstr(v));
                }
            }
        }

        // 构建客户端（每次请求独立，verify/timeout/proxy 可不同）
        let mut builder = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(!verify);
        if let Some(t) = timeout {
            builder = builder.timeout(Duration::from_secs_f64(t));
        }
        if let Some(proxies) = &opts.proxies {
            match proxies {
                Value::Object(pm) => {
                    if let Some(u) = pm.get("http").filter(|v| truthy(v)) {
                        let us = vstr(u);
                        let p = reqwest::Proxy::http(&us).map_err(|e| net_err(e.to_string()))?;
                        builder = builder.proxy(p);
                    }
                    if let Some(u) = pm.get("https").filter(|v| truthy(v)) {
                        let us = vstr(u);
                        let p = reqwest::Proxy::https(&us).map_err(|e| net_err(e.to_string()))?;
                        builder = builder.proxy(p);
                    }
                }
                Value::String(s) if !s.is_empty() => {
                    let p = reqwest::Proxy::all(s).map_err(|e| net_err(e.to_string()))?;
                    builder = builder.proxy(p);
                }
                _ => {}
            }
        }
        let client = builder.build().map_err(|e| net_err(e.to_string()))?;

        let mut current_url = parsed_url;
        let mut current_method = method_u.clone();
        let mut current_body = opts.body.clone();
        let mut current_json = opts.json_body.clone();
        let mut history: Vec<Value> = Vec::new();
        let mut redirects = 0i64;
        let max_redirects = self
            .p
            .limits
            .get("maxRedirects")
            .and_then(|v| v.as_i64())
            .filter(|n| *n > 0)
            .unwrap_or(DEFAULT_MAX_REDIRECTS);

        let final_resp;
        loop {
            let req_method = reqwest::Method::from_bytes(current_method.as_bytes())
                .map_err(|e| net_err(e.to_string()))?;
            let mut rb = client.request(req_method, current_url.clone());
            for (k, v) in &headers {
                let name = reqwest::header::HeaderName::from_bytes(k.as_bytes())
                    .map_err(|e| net_err(e.to_string()))?;
                let val = reqwest::header::HeaderValue::from_str(v)
                    .map_err(|e| net_err(e.to_string()))?;
                rb = rb.header(name, val);
            }
            if let Some(b) = &current_body {
                rb = rb.body(b.clone());
            } else if let Some(j) = &current_json {
                rb = rb.json(j);
            }
            let resp = rb.send().map_err(|e| net_err(e.to_string()))?;
            let status = resp.status();
            let rheaders = headers_from_reqwest(resp.headers());
            absorb_cookies(&mut self.cookie_jar, &rheaders);

            if allow_redirects && is_redirect(status.as_u16()) {
                let location = header_get(&rheaders, "location")
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                if let Some(loc) = location {
                    if redirects >= max_redirects {
                        return Err(net_err(format!(
                            "Exceeded {} redirects.",
                            max_redirects
                        )));
                    }
                    history.push(json!({
                        "status": status.as_u16(),
                        "url": current_url.as_str(),
                        "headers": headers_to_obj(&rheaders),
                    }));
                    let next_url = current_url
                        .join(&loc)
                        .map_err(|e| net_err(e.to_string()))?;
                    let code = status.as_u16();
                    let transform_to_get = code == 303 && current_method != "HEAD"
                        || (matches!(code, 301 | 302) && current_method == "POST");
                    if transform_to_get {
                        current_method = "GET".to_string();
                        current_body = None;
                        current_json = None;
                        headers.retain(|(k, _)| {
                            !k.eq_ignore_ascii_case("content-length")
                                && !k.eq_ignore_ascii_case("content-type")
                        });
                    }
                    current_url = next_url;
                    redirects += 1;
                    continue;
                }
            }
            final_resp = (resp, current_url.clone());
            break;
        }

        let (resp, final_url) = final_resp;
        let status = resp.status();
        let reason = status.canonical_reason().unwrap_or("").to_string();
        let resp_headers = headers_from_reqwest(resp.headers());
        let raw = resp.bytes().map_err(|e| net_err(e.to_string()))?.to_vec();
        let dur = t0.elapsed().as_millis() as i64;

        self.budget.commit(raw.len());

        let encoding = charset_of(&resp_headers);
        let body_text = decode_text(&raw, encoding.as_deref());
        let cookies_obj = {
            let mut m = Map::new();
            for (k, v) in parse_set_cookies(&resp_headers) {
                m.insert(k, Value::String(v));
            }
            Value::Object(m)
        };
        let result = json!({
            "ok": true,
            "status": status.as_u16(),
            "reason": reason,
            "url": final_url.as_str(),
            "headers": headers_to_obj(&resp_headers),
            "body": body_text,
            "bodyBase64": base64::engine::general_purpose::STANDARD.encode(&raw),
            "bytes": raw.len(),
            "elapsedMs": dur,
            "encoding": encoding,
            "cookies": cookies_obj,
            "history": history,
        });

        if self.p.self_capture {
            let har_req_body: Vec<u8> = if let Some(b) = &opts.har_body {
                b.clone()
            } else if let Some(b) = &opts.body {
                b.clone()
            } else if let Some(j) = &opts.json_body {
                match j {
                    Value::String(s) => s.as_bytes().to_vec(),
                    other => serde_json::to_vec(other).unwrap_or_default(),
                }
            } else {
                Vec::new()
            };
            self.har.add(
                &method_u,
                final_url.as_str(),
                status.as_u16() as i64,
                &orig_headers,
                &resp_headers,
                &har_req_body,
                &raw,
                &started,
                dur,
                "self",
                false,
                &reason,
            );
            self.har.save()?;
        }

        Ok(result)
    }
}

fn absorb_cookies(jar: &mut HashMap<String, String>, headers: &[(String, String)]) {
    for (k, v) in parse_set_cookies(headers) {
        jar.insert(k, v);
    }
}

fn headers_from_reqwest(hm: &reqwest::header::HeaderMap) -> Vec<(String, String)> {
    hm.iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                v.to_str().unwrap_or("").to_string(),
            )
        })
        .collect()
}

pub fn make_client(ctx: &Value) -> NetClient {
    let policy = Policy::from_context(ctx);
    NetClient::new(policy, ctx)
}

// --------------------------------------------------------------------------- //
// HTML 解析 / 结构化抽取
// --------------------------------------------------------------------------- //

fn parse_selector(selector: &str) -> Option<Selector> {
    Selector::parse(selector).ok()
}

fn element_text(el: &scraper::ElementRef) -> String {
    el.text()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// 对齐 Python `select(html, selector, mode="text", attr=None, limit=0)`。
pub fn select(
    html: &str,
    selector: &str,
    mode: &str,
    attr: Option<&str>,
    limit: i64,
) -> Vec<Value> {
    let doc = Html::parse_document(html);
    let sel = match parse_selector(selector) {
        Some(s) => s,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for el in doc.select(&sel) {
        if limit > 0 && out.len() as i64 >= limit {
            break;
        }
        let val = match mode {
            "attr" => match el.attr(attr.unwrap_or("href")) {
                Some(v) => Value::String(v.to_string()),
                None => Value::Null,
            },
            "html" => Value::String(el.html()),
            "node" => {
                let mut attrs = Map::new();
                for (k, v) in el.value().attrs() {
                    attrs.insert(k.to_string(), Value::String(v.to_string()));
                }
                json!({
                    "tag": el.value().name(),
                    "text": element_text(&el),
                    "attrs": Value::Object(attrs),
                })
            }
            _ => Value::String(element_text(&el)),
        };
        out.push(val);
    }
    out
}

/// 对齐 Python `extract(html, schema)`：`{字段: {selector, mode, attr, multiple, regex}}`。
pub fn extract(html: &str, schema: &Value) -> Value {
    let doc = Html::parse_document(html);
    let mut out = Map::new();
    let rules = match schema {
        Value::Object(m) => m,
        _ => return Value::Object(out),
    };
    for (key, rule_val) in rules {
        let rule: Map<String, Value> = match rule_val {
            Value::String(s) => {
                let mut m = Map::new();
                m.insert("selector".into(), Value::String(s.clone()));
                m
            }
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        let sel_str = rule
            .get("selector")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mode = rule.get("mode").and_then(|v| v.as_str()).unwrap_or("text");
        let attr = rule.get("attr").and_then(|v| v.as_str());
        let many = rule
            .get("multiple")
            .map(truthy)
            .unwrap_or(false);
        let rx = rule
            .get("regex")
            .filter(|v| truthy(v))
            .and_then(|v| v.as_str())
            .and_then(|s| Regex::new(s).ok());
        let sel = parse_selector(sel_str);
        let mut vals: Vec<Value> = Vec::new();
        if let Some(sel) = sel {
            for el in doc.select(&sel) {
                let mut v = match mode {
                    "attr" => el.attr(attr.unwrap_or("href")).unwrap_or("").to_string(),
                    "html" => el.html(),
                    _ => element_text(&el),
                };
                if let Some(rx) = &rx {
                    v = match rx.captures(&v) {
                        Some(caps) => {
                            if caps.len() > 1 {
                                caps.get(1)
                                    .or_else(|| caps.get(0))
                                    .map(|m| m.as_str().to_string())
                                    .unwrap_or_default()
                            } else {
                                caps.get(0)
                                    .map(|m| m.as_str().to_string())
                                    .unwrap_or_default()
                            }
                        }
                        None => String::new(),
                    };
                }
                vals.push(Value::String(v));
            }
        }
        if many {
            out.insert(key.clone(), Value::Array(vals));
        } else {
            out.insert(
                key.clone(),
                vals.into_iter().next().unwrap_or(Value::Null),
            );
        }
    }
    Value::Object(out)
}

/// 对齐 Python `links(html, base="", pattern=None, same_host=False, limit=0)`。
pub fn links(
    html: &str,
    base: &str,
    pattern: Option<&str>,
    same_host: bool,
    limit: i64,
) -> Vec<String> {
    let doc = Html::parse_document(html);
    let base_host: Option<String> = if !base.is_empty() {
        reqwest::Url::parse(base)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
    } else {
        None
    };
    let rx = pattern
        .filter(|p| !p.is_empty())
        .and_then(|p| Regex::new(p).ok());
    let sel = match parse_selector("a[href]") {
        Some(s) => s,
        None => return Vec::new(),
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for a in doc.select(&sel) {
        let raw_href = match a.attr("href") {
            Some(h) => h,
            None => continue,
        };
        let joined = if !base.is_empty() {
            match reqwest::Url::parse(base).and_then(|b| b.join(raw_href)) {
                Ok(u) => u.to_string(),
                Err(_) => continue,
            }
        } else {
            raw_href.to_string()
        };
        let (scheme, host, _path, _query) = url_parts(&joined);
        if scheme != "http" && scheme != "https" {
            continue;
        }
        if let Some(rx) = &rx {
            if !rx.is_match(&joined) {
                continue;
            }
        }
        if same_host {
            if let Some(bh) = &base_host {
                if host.as_deref() != Some(bh.as_str()) {
                    continue;
                }
            }
        }
        let href = joined.split('#').next().unwrap_or("").to_string();
        if seen.contains(&href) {
            continue;
        }
        seen.insert(href.clone());
        out.push(href);
        if limit > 0 && out.len() as i64 >= limit {
            break;
        }
    }
    out
}

pub fn table(html: &str, selector: &str) -> Vec<Vec<String>> {
    let doc = Html::parse_document(html);
    let sel = match parse_selector(selector) {
        Some(s) => s,
        None => return Vec::new(),
    };
    let node = match doc.select(&sel).next() {
        Some(n) => n,
        None => return Vec::new(),
    };
    let tr_sel = match parse_selector("tr") {
        Some(s) => s,
        None => return Vec::new(),
    };
    let cell_sel = match parse_selector("th, td") {
        Some(s) => s,
        None => return Vec::new(),
    };
    let mut rows = Vec::new();
    for tr in node.select(&tr_sel) {
        let cells: Vec<String> = tr.select(&cell_sel).map(|c| element_text(&c)).collect();
        if !cells.is_empty() {
            rows.push(cells);
        }
    }
    rows
}

pub fn to_html_text(html: &str) -> String {
    let doc = Html::parse_document(html);
    let root = doc.root_element();
    element_text(&root)
}

/// 对齐 Python `regex_all(text, pattern, group=0)`。
pub fn regex_all(text: &str, pattern: &str, group: i64) -> Vec<Value> {
    let rx = match Regex::new(pattern) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for m in rx.captures_iter(text) {
        let val: Value = if group == 0 {
            m.get(0)
                .map(|g| Value::String(g.as_str().to_string()))
                .unwrap_or(Value::Null)
        } else {
            let total_groups = m.len().saturating_sub(1) as i64;
            let mut lastindex: Option<i64> = None;
            for i in 1..=total_groups {
                if m.get(i as usize).is_some() {
                    lastindex = Some(i);
                }
            }
            match lastindex {
                None => {
                    if group <= total_groups {
                        m.get(group as usize)
                            .map(|g| Value::String(g.as_str().to_string()))
                            .unwrap_or(Value::Null)
                    } else {
                        m.get(0)
                            .map(|g| Value::String(g.as_str().to_string()))
                            .unwrap_or(Value::Null)
                    }
                }
                Some(li) => {
                    if group <= li {
                        m.get(group as usize)
                            .or_else(|| m.get(0))
                            .map(|g| Value::String(g.as_str().to_string()))
                            .unwrap_or(Value::Null)
                    } else {
                        m.get(0)
                            .map(|g| Value::String(g.as_str().to_string()))
                            .unwrap_or(Value::Null)
                    }
                }
            }
        };
        out.push(val);
    }
    out
}

// --------------------------------------------------------------------------- //
// 队列爬虫（无页数/深度/限速上限）
// --------------------------------------------------------------------------- //

#[derive(Clone, Default)]
pub struct CrawlOpts {
    pub selector: Option<String>,
    pub schema: Option<Value>,
    pub link_pattern: Option<String>,
    pub max_pages: Option<i64>,
    pub depth: i64,
    pub same_host: bool,
    pub out: Option<String>,
    pub out_format: String,
    pub delay_ms: Option<i64>,
}

pub fn crawl(client: &mut NetClient, start: &Value, opts: CrawlOpts) -> RtResult<Value> {
    let mut queue: VecDeque<(String, i64)> = VecDeque::new();
    match start {
        Value::Array(a) => {
            for u in a {
                queue.push_back((vstr(u), 0));
            }
        }
        Value::Null => queue.push_back((String::new(), 0)),
        other => queue.push_back((vstr(other), 0)),
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut items: Vec<Value> = Vec::new();
    let mut pages: Vec<Value> = Vec::new();
    let delay = opts.delay_ms.unwrap_or(0).max(0) as f64 / 1000.0;
    let maxp = opts.max_pages.unwrap_or(0);

    let selector = opts.selector.clone().filter(|s| !s.is_empty());
    let schema = opts.schema.clone().filter(truthy);
    let out_format = if opts.out_format.is_empty() {
        "jsonl".to_string()
    } else {
        opts.out_format.clone()
    };

    while !queue.is_empty() && (maxp == 0 || (pages.len() as i64) < maxp) {
        let (url, dep) = match queue.pop_front() {
            Some(x) => x,
            None => break,
        };
        if seen.contains(&url) {
            continue;
        }
        seen.insert(url.clone());
        let res = match client.request(
            "GET",
            &url,
            RequestOpts {
                cap: "crawler".to_string(),
                ..Default::default()
            },
        ) {
            Ok(r) => r,
            Err(e) => {
                pages.push(json!({
                    "url": url,
                    "error": e.code,
                    "message": e.message,
                }));
                continue;
            }
        };
        let html = res
            .get("body")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut row = json!({
            "url": res.get("url").cloned().unwrap_or(Value::Null),
            "status": res.get("status").cloned().unwrap_or(Value::Null),
            "bytes": res.get("bytes").cloned().unwrap_or(Value::Null),
            "elapsedMs": res.get("elapsedMs").cloned().unwrap_or(Value::Null),
            "depth": dep,
            "headers": res.get("headers").cloned().unwrap_or(json!({})),
        });
        if let Some(sel) = &selector {
            let vals = select(&html, sel, "text", None, 0);
            if let Value::Object(ref mut m) = row {
                m.insert("items".into(), Value::Array(vals.clone()));
            }
            items.extend(vals);
        }
        if let Some(sch) = &schema {
            let data = extract(&html, sch);
            if let Value::Object(ref mut m) = row {
                m.insert("data".into(), data.clone());
            }
            items.push(data);
        }
        pages.push(row);
        if dep < opts.depth {
            let res_url = res
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or(url.as_str())
                .to_string();
            for nxt in links(
                &html,
                &res_url,
                opts.link_pattern.as_deref(),
                opts.same_host,
                0,
            ) {
                if !seen.contains(&nxt) {
                    queue.push_back((nxt, dep + 1));
                }
            }
        }
        if delay > 0.0 {
            thread::sleep(Duration::from_secs_f64(delay));
        }
    }

    let visited: Vec<Value> = pages
        .iter()
        .map(|p| p.get("url").cloned().unwrap_or(Value::Null))
        .collect();
    let truncated = !queue.is_empty();
    let mut result = json!({
        "pages": pages.len(),
        "items": items.len(),
        "visited": visited,
        "data": items,
        "pages_detail": pages,
        "truncated": truncated,
    });
    if let Some(out) = opts.out.as_deref().filter(|s| !s.is_empty()) {
        let rows = if selector.is_some() || schema.is_some() {
            items
        } else {
            pages
        };
        let exp = export(&Value::Array(rows), out, &out_format)?;
        if let Value::Object(ref mut m) = result {
            m.insert("out".into(), exp);
        }
    }
    Ok(result)
}

fn csv_escape(field: &str, delim: char) -> String {
    let needs_quote = field.contains(delim)
        || field.contains('"')
        || field.contains('\n')
        || field.contains('\r');
    if needs_quote {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn csv_cell(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string(),
    }
}

pub fn abs_path_str(p: &str) -> String {
    match std::path::absolute(Path::new(p)) {
        Ok(pb) => pb.to_string_lossy().to_string(),
        Err(_) => p.to_string(),
    }
}

/// 对齐 Python `export(rows, out, fmt="jsonl")`：json / jsonl / csv / tsv / 其它按 jsonl。
pub fn export(rows: &Value, out: &str, fmt: &str) -> RtResult<Value> {
    let out_abs = abs_path_str(out);
    let out_path = Path::new(&out_abs);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let format = if fmt.is_empty() {
        "jsonl".to_string()
    } else {
        fmt.to_ascii_lowercase()
    };
    let row_list: &Vec<Value> = match rows {
        Value::Array(a) => a,
        _ => &Vec::new(),
    };
    let mut content = String::new();
    match format.as_str() {
        "json" => {
            content = serde_json::to_string_pretty(rows)
                .map_err(|e| RtError::internal(e.to_string()))?;
        }
        "csv" | "tsv" => {
            let delim = if format == "tsv" { '\t' } else { ',' };
            let mut flat: Vec<Map<String, Value>> = Vec::new();
            for r in row_list {
                let mut m = Map::new();
                match r {
                    Value::Object(rm) => {
                        for (k, v) in rm {
                            let nv = match v {
                                Value::Object(_) | Value::Array(_) => {
                                    Value::String(serde_json::to_string(v).unwrap_or_default())
                                }
                                _ => v.clone(),
                            };
                            m.insert(k.clone(), nv);
                        }
                    }
                    other => {
                        m.insert("value".into(), other.clone());
                    }
                }
                flat.push(m);
            }
            let mut keys: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            for r in &flat {
                for k in r.keys() {
                    if seen.insert(k.clone()) {
                        keys.push(k.clone());
                    }
                }
            }
            keys.sort();
            // header
            let header = keys
                .iter()
                .map(|k| csv_escape(k, delim))
                .collect::<Vec<_>>()
                .join(&delim.to_string());
            content.push_str(&header);
            content.push_str("\r\n");
            for r in &flat {
                let line = keys
                    .iter()
                    .map(|k| csv_escape(&csv_cell(r.get(k)), delim))
                    .collect::<Vec<_>>()
                    .join(&delim.to_string());
                content.push_str(&line);
                content.push_str("\r\n");
            }
        }
        _ => {
            for r in row_list {
                let line =
                    serde_json::to_string(r).map_err(|e| RtError::internal(e.to_string()))?;
                content.push_str(&line);
                content.push('\n');
            }
        }
    }
    fs::write(out_path, content.as_bytes())?;
    let bytes = fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
    Ok(json!({
        "path": out_abs,
        "rows": row_list.len(),
        "format": format,
        "bytes": bytes,
    }))
}

/// 对齐 Python `har_summary(path, limit=50)`。
pub fn har_summary(path: &str, limit: i64) -> Value {
    if path.is_empty() || !Path::new(path).is_file() {
        return json!({"exists": false, "path": path, "entries": 0, "items": []});
    }
    let parsed = fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()));
    let entries = match parsed {
        Ok(v) => v
            .get("log")
            .and_then(|l| l.get("entries"))
            .and_then(|e| e.as_array())
            .cloned()
            .unwrap_or_default(),
        Err(e) => {
            return json!({
                "exists": true,
                "path": path,
                "entries": 0,
                "items": [],
                "parseError": truncate_chars(&e, 200),
            });
        }
    };
    let mut items: Vec<Value> = Vec::new();
    let take_n = limit.max(0) as usize;
    for e in entries.iter().take(take_n) {
        let r = e.get("request").unwrap_or(&Value::Null);
        let resp = e.get("response").unwrap_or(&Value::Null);
        let x = e.get("_seltranbox").unwrap_or(&Value::Null);
        let req_body_size = r
            .get("postData")
            .and_then(|p| p.get("size"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let resp_body_size = resp
            .get("content")
            .and_then(|c| c.get("size"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let req_headers = r
            .get("headersMap")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let resp_headers = resp
            .get("headersMap")
            .cloned()
            .unwrap_or_else(|| json!({}));
        items.push(json!({
            "method": r.get("method").cloned().unwrap_or(Value::Null),
            "url": r.get("url").cloned().unwrap_or(Value::Null),
            "status": resp.get("status").cloned().unwrap_or(Value::Null),
            "host": x.get("host").cloned().unwrap_or(Value::Null),
            "path": x.get("path").cloned().unwrap_or(Value::Null),
            "note": x.get("note").cloned().unwrap_or(Value::Null),
            "tunnel": x.get("tunnel").cloned().unwrap_or(Value::Null),
            "time": e.get("time").cloned().unwrap_or(Value::Null),
            "reqHeaders": req_headers,
            "respHeaders": resp_headers,
            "reqBodySize": req_body_size,
            "respBodySize": resp_body_size,
        }));
    }
    let bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    json!({
        "exists": true,
        "path": abs_path_str(path),
        "entries": entries.len(),
        "bytes": bytes,
        "items": items,
    })
}

// --------------------------------------------------------------------------- //
// 本地抓包代理：HTTP 转发 + HTTPS CONNECT 隧道 + 可选 MITM 入口
// --------------------------------------------------------------------------- //

const PROXY_TIMEOUT_CAP: f64 = 120.0;

fn read_line_limited(stream: &mut TcpStream, max: usize) -> Option<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return None;
                }
                break;
            }
            Ok(_) => {
                buf.push(byte[0]);
                if byte[0] == b'\n' || buf.len() >= max {
                    break;
                }
            }
            Err(_) => {
                if buf.is_empty() {
                    return None;
                }
                break;
            }
        }
    }
    Some(buf)
}

fn read_proxy_headers(stream: &mut TcpStream) -> Option<(String, Vec<(String, String)>)> {
    let first_bytes = read_line_limited(stream, 65536)?;
    let first = String::from_utf8_lossy(&first_bytes).trim().to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let line = match read_line_limited(stream, 65536) {
            Some(l) => l,
            None => break,
        };
        if line == b"\r\n" || line == b"\n" || line.is_empty() {
            break;
        }
        let s = String::from_utf8_lossy(&line);
        if let Some((k, v)) = s.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Some((first, headers))
}

fn proxy_rec_add_save(
    rec: &Arc<Mutex<HarRecorder>>,
    method: &str,
    url: &str,
    status: i64,
    req_headers: &[(String, String)],
    resp_headers: &[(String, String)],
    req_body: &[u8],
    resp_body: &[u8],
    started: &str,
    duration_ms: i64,
    note: &str,
    tunnel: bool,
    reason: &str,
) {
    if let Ok(mut r) = rec.lock() {
        r.add(
            method,
            url,
            status,
            req_headers,
            resp_headers,
            req_body,
            resp_body,
            started,
            duration_ms,
            note,
            tunnel,
            reason,
        );
        let _ = r.save();
    }
}

/// 双向转发，返回总字节数。对齐 Python `CaptureProxy.pipe`。
pub fn pipe(a: TcpStream, b: TcpStream) -> i64 {
    let total = Arc::new(AtomicU64::new(0));
    let a_clone = match a.try_clone() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let b_clone = match b.try_clone() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let total1 = total.clone();
    let t1 = thread::spawn(move || {
        copy_loop(a, b_clone, total1);
    });
    let total2 = total.clone();
    let t2 = thread::spawn(move || {
        copy_loop(b, a_clone, total2);
    });
    let _ = t1.join();
    let _ = t2.join();
    total.load(Ordering::Relaxed) as i64
}

fn copy_loop(mut src: TcpStream, mut dst: TcpStream, total: Arc<AtomicU64>) {
    let mut buf = [0u8; 65536];
    loop {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if dst.write_all(&buf[..n]).is_err() {
                    break;
                }
                total.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(_) => break,
        }
    }
    let _ = dst.shutdown(Shutdown::Write);
}

fn handle_proxy_conn(
    mut stream: TcpStream,
    policy: Policy,
    rec: Arc<Mutex<HarRecorder>>,
    timeout_s: f64,
    mitm: bool,
    ca: Option<Arc<crate::capabilities::CertAuthority>>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let (first, headers) = match read_proxy_headers(&mut stream) {
        Some(x) => x,
        None => return,
    };
    if first.is_empty() {
        return;
    }
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    if method.eq_ignore_ascii_case("CONNECT") {
        proxy_tunnel(&mut stream, &target, &policy, &rec, timeout_s, mitm, ca);
    } else if target.starts_with("http://") || target.starts_with("https://") {
        proxy_forward(&mut stream, &method, &target, &headers, &rec, timeout_s);
    } else {
        let host = header_get(&headers, "host").map(|s| s.to_string());
        if let Some(host) = host {
            let scheme = if mitm { "https" } else { "http" };
            let url = format!("{}://{}{}", scheme, host, target);
            proxy_forward(&mut stream, &method, &url, &headers, &rec, timeout_s);
        } else {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn proxy_tunnel(
    stream: &mut TcpStream,
    target: &str,
    _policy: &Policy,
    rec: &Arc<Mutex<HarRecorder>>,
    timeout_s: f64,
    mitm: bool,
    ca: Option<Arc<crate::capabilities::CertAuthority>>,
) {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().unwrap_or(443),
        ),
        None => (target.to_string(), 443),
    };
    if mitm {
        if let Some(ca) = ca {
            let sess = crate::capabilities::MitmSession::new(
                ca,
                rec.clone(),
                _policy.clone(),
                "mitm-decrypted",
            );
            let _ = sess.run(stream, target);
            return;
        }
    }
    let _ = timeout_s;
    let t0 = Instant::now();
    let started = now_utc_ms();
    let addrs = match (host.as_str(), port).to_socket_addrs() {
        Ok(a) => a.collect::<Vec<_>>(),
        Err(e) => {
            let note = format!("connect-failed: {}", truncate_chars(&e.to_string(), 120));
            proxy_rec_add_save(
                rec,
                "CONNECT",
                &format!("https://{}/", target),
                0,
                &[],
                &[],
                &[],
                &[],
                &started,
                0,
                &note,
                true,
                "",
            );
            let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }
    };
    let mut upstream: Option<TcpStream> = None;
    let mut last_err = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(s) => {
                upstream = Some(s);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let upstream = match upstream {
        Some(s) => s,
        None => {
            let note = format!("connect-failed: {}", truncate_chars(&last_err, 120));
            proxy_rec_add_save(
                rec,
                "CONNECT",
                &format!("https://{}/", target),
                0,
                &[],
                &[],
                &[],
                &[],
                &started,
                0,
                &note,
                true,
                "",
            );
            let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }
    };
    // 清除读超时，避免长连接隧道被 60s 截断（pipe 使用独立 clone）
    let _ = stream.set_read_timeout(None);
    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = stream.flush();
    let client_clone = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let n = pipe(client_clone, upstream);
    let dur = t0.elapsed().as_millis() as i64;
    let note = format!("HTTPS CONNECT 隧道，双向转发 {} 字节", n);
    proxy_rec_add_save(
        rec,
        "CONNECT",
        &format!("https://{}/", target),
        200,
        &[],
        &[],
        &[],
        &[],
        &started,
        dur,
        &note,
        true,
        "",
    );
}

fn read_exact_bytes(stream: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    let mut filled = 0usize;
    while filled < n {
        match stream.read(&mut out[filled..]) {
            Ok(0) => break,
            Ok(k) => filled += k,
            Err(_) => break,
        }
    }
    out.truncate(filled);
    out
}

#[allow(clippy::too_many_arguments)]
fn proxy_forward(
    stream: &mut TcpStream,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    rec: &Arc<Mutex<HarRecorder>>,
    timeout_s: f64,
) {
    let length = header_get(headers, "content-length")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let body = if length > 0 {
        read_exact_bytes(stream, length)
    } else {
        Vec::new()
    };
    let mut clean: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            !matches!(
                kl.as_str(),
                "proxy-connection"
                    | "proxy-authorization"
                    | "connection"
                    | "host"
                    | "content-length"
            )
        })
        .cloned()
        .collect();
    clean.push(("Host".into(), url_netloc(url)));
    let t0 = Instant::now();
    let started = now_utc_ms();
    let mut builder = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .no_proxy();
    let tsec = if timeout_s > 0.0 && timeout_s <= 86400.0 * 365.0 {
        timeout_s
    } else {
        PROXY_TIMEOUT_CAP
    };
    builder = builder.timeout(Duration::from_secs_f64(tsec));
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            proxy_rec_add_save(
                rec,
                method,
                url,
                0,
                headers,
                &[],
                &body,
                &[],
                &started,
                t0.elapsed().as_millis() as i64,
                &format!("proxy-error: {}", truncate_chars(&e.to_string(), 200)),
                false,
                "",
            );
            let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }
    };
    let req_method = reqwest::Method::from_bytes(method.as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let mut rb = client.request(req_method, url);
    for (k, v) in &clean {
        if let (Ok(name), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            reqwest::header::HeaderValue::from_str(v),
        ) {
            rb = rb.header(name, val);
        }
    }
    if !body.is_empty() {
        rb = rb.body(body.clone());
    }
    match rb.send() {
        Ok(resp) => {
            let status = resp.status();
            let reason = status.canonical_reason().unwrap_or("").to_string();
            let rh = headers_from_reqwest(resp.headers());
            let payload = match resp.bytes() {
                Ok(b) => b.to_vec(),
                Err(e) => {
                    proxy_rec_add_save(
                        rec,
                        method,
                        url,
                        0,
                        headers,
                        &[],
                        &body,
                        &[],
                        &started,
                        t0.elapsed().as_millis() as i64,
                        &format!("proxy-error: {}", truncate_chars(&e.to_string(), 200)),
                        false,
                        "",
                    );
                    let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    return;
                }
            };
            let dur = t0.elapsed().as_millis() as i64;
            proxy_rec_add_save(
                rec,
                method,
                url,
                status.as_u16() as i64,
                headers,
                &rh,
                &body,
                &payload,
                &started,
                dur,
                "proxy",
                false,
                &reason,
            );
            let mut head = format!(
                "HTTP/1.1 {} {}\r\nContent-Length: {}\r\n",
                status.as_u16(),
                reason,
                payload.len()
            );
            for (k, v) in &rh {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "content-length" | "transfer-encoding" | "connection"
                ) {
                    continue;
                }
                head.push_str(&format!("{}: {}\r\n", k, v));
            }
            let mut resp_bytes = head.into_bytes();
            resp_bytes.extend_from_slice(b"\r\n");
            resp_bytes.extend_from_slice(&payload);
            let _ = stream.write_all(&resp_bytes);
            let _ = stream.flush();
        }
        Err(e) => {
            proxy_rec_add_save(
                rec,
                method,
                url,
                0,
                headers,
                &[],
                &body,
                &[],
                &started,
                t0.elapsed().as_millis() as i64,
                &format!("proxy-error: {}", truncate_chars(&e.to_string(), 200)),
                false,
                "",
            );
            let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        }
    }
}

/// 本地抓包代理：真实 `TcpListener` + 线程实现。
pub struct CaptureProxy {
    pub policy: Policy,
    pub rec: Arc<Mutex<HarRecorder>>,
    pub port: u16,
    pub host: String,
    pub timeout_s: f64,
    pub mitm: bool,
    pub ca: Option<Arc<crate::capabilities::CertAuthority>>,
    pub bound_port: u16,
    stop: Arc<AtomicBool>,
    listener: Option<TcpListener>,
    handle: Option<JoinHandle<()>>,
}

impl CaptureProxy {
    pub fn new(
        policy: Policy,
        har_path: &str,
        port: u16,
        host: &str,
        mitm: bool,
    ) -> RtResult<CaptureProxy> {
        let timeout_s = timeout_seconds_json(policy.limits.get("requestTimeoutMs"), DEFAULT_REQUEST_TIMEOUT_MS)
            .unwrap_or(PROXY_TIMEOUT_CAP);
        let mitm = mitm || policy.mitm;
        let ca = if mitm {
            let ca_dir: PathBuf = if !policy.run_dir.is_empty() {
                Path::new(&policy.run_dir).join("ca")
            } else {
                let hp = Path::new(har_path);
                let abs = std::path::absolute(hp).unwrap_or_else(|_| hp.to_path_buf());
                abs.parent()
                    .map(|p| p.join("ca"))
                    .unwrap_or_else(|| PathBuf::from("ca"))
            };
            Some(Arc::new(crate::capabilities::CertAuthority::new(
                &ca_dir.to_string_lossy(),
                "SeltranBox Local CA",
            )?))
        } else {
            None
        };
        let listener = TcpListener::bind((host, port)).map_err(|e| {
            RtError::new(
                "E_BIND",
                format!("绑定 {}:{} 失败: {}", host, port, e),
            )
        })?;
        let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        Ok(CaptureProxy {
            policy,
            rec: Arc::new(Mutex::new(HarRecorder::new(har_path))),
            port,
            host: host.to_string(),
            timeout_s,
            mitm,
            ca,
            bound_port,
            stop: Arc::new(AtomicBool::new(false)),
            listener: Some(listener),
            handle: None,
        })
    }

    pub fn start(&mut self) -> Value {
        if let Some(listener) = self.listener.take() {
            let _ = listener.set_nonblocking(true);
            let stop = self.stop.clone();
            let policy = self.policy.clone();
            let rec = self.rec.clone();
            let timeout_s = self.timeout_s;
            let mitm = self.mitm;
            let ca = self.ca.clone();
            let handle = thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let policy = policy.clone();
                            let rec = rec.clone();
                            let ca = ca.clone();
                            thread::spawn(move || {
                                handle_proxy_conn(stream, policy, rec, timeout_s, mitm, ca);
                            });
                        }
                        Err(ref e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            });
            self.handle = Some(handle);
        }
        let har = self
            .rec
            .lock()
            .map(|r| r.path.clone())
            .unwrap_or_default();
        let mut info = json!({
            "host": self.host,
            "port": self.port,
            "har": har,
            "mitm": self.mitm,
        });
        if let Some(ca) = &self.ca {
            if let Value::Object(ref mut m) = info {
                m.insert("ca".into(), ca.info());
            }
        }
        info
    }

    pub fn serve_forever(&mut self) {
        let _ = self.start();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    pub fn stop(&mut self) -> Value {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        if let Ok(rec) = self.rec.lock() {
            let _ = rec.save();
            rec.summary()
        } else {
            json!({"entries": 0, "hosts": [], "path": "", "bytes": 0})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "seltranbox_test_{}_{}_{}",
            std::process::id(),
            name,
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        p
    }

    #[test]
    fn timeout_seconds_behaviour() {
        assert_eq!(timeout_seconds(Some(0.0), 120_000.0), None);
        assert_eq!(timeout_seconds(Some(-5.0), 120_000.0), None);
        assert_eq!(
            timeout_seconds(Some(4611686018427387904.0), 120_000.0),
            None
        );
        assert_eq!(timeout_seconds(Some(120_000.0), 1000.0), Some(120.0));
        assert_eq!(timeout_seconds(None, 120_000.0), Some(120.0));
        assert_eq!(
            timeout_seconds(Some((86400i64 * 366 * 1000) as f64), 120_000.0),
            None
        );
    }

    #[test]
    fn select_extract_text_regex() {
        let html = r#"<html><body><div id="a"><a class="l" href="/x">Hello <b>World</b></a><a class="l" href="https://e.com/y">Two</a></div><h1>Title</h1></body></html>"#;
        let texts = select(html, "a", "text", None, 0);
        assert_eq!(texts[0], json!("Hello World"));
        assert_eq!(texts[1], json!("Two"));
        let hrefs = select(html, "a", "attr", Some("href"), 1);
        assert_eq!(hrefs, vec![json!("/x")]);
        let nodes = select(html, "a.l", "node", None, 0);
        assert_eq!(nodes[0]["tag"], json!("a"));
        assert_eq!(nodes[0]["attrs"]["class"], json!("l"));
        let htm = select(html, "h1", "html", None, 0);
        assert_eq!(htm[0], json!("<h1>Title</h1>"));
        let schema = json!({
            "title": {"selector": "h1"},
            "links": {"selector": "a", "mode": "attr", "attr": "href", "multiple": true},
            "first": "h1",
            "rx": {"selector": "h1", "regex": "Ti(t)le", "multiple": false},
            "rxMany": {"selector": "a", "regex": "Two", "multiple": true}
        });
        let data = extract(html, &schema);
        assert_eq!(data["title"], json!("Title"));
        assert_eq!(data["links"], json!(["/x", "https://e.com/y"]));
        assert_eq!(data["first"], json!("Title"));
        assert_eq!(data["rx"], json!("t"));
        assert_eq!(data["rxMany"], json!(["", "Two"]));
        assert_eq!(to_html_text("<div>a <b>b</b> c</div>"), "a b c");
        assert_eq!(
            regex_all("a1 b22 c333", r"([a-z])(\d+)", 2),
            vec![json!("1"), json!("22"), json!("333")]
        );
        assert_eq!(
            regex_all("a1 b22", r"[a-z]\d+", 0),
            vec![json!("a1"), json!("b22")]
        );
    }

    #[test]
    fn links_table() {
        let html = r#"<a href="/a#frag">A</a><a href="/a">Dup</a><a href="mailto:x@y">M</a><a href="http://other.com/b">B</a>"#;
        let out = links(html, "http://example.com/dir/page", None, false, 0);
        assert_eq!(out, vec!["http://example.com/a", "http://other.com/b"]);
        let same = links(html, "http://example.com/", None, true, 0);
        assert_eq!(same, vec!["http://example.com/a"]);
        let pat = links(html, "", Some("other"), false, 0);
        assert_eq!(pat, vec!["http://other.com/b"]);

        let tbl = r#"<table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table>"#;
        assert_eq!(
            table(tbl, "table"),
            vec![
                vec!["A".to_string(), "B".to_string()],
                vec!["1".to_string(), "2".to_string()]
            ]
        );
    }

    #[test]
    fn har_and_export() {
        let dir = tmp_path("har");
        fs::create_dir_all(&dir).unwrap();
        let har_path = dir.join("capture.har");
        let har_str = har_path.to_string_lossy().to_string();
        let mut rec = HarRecorder::new(&har_str);
        rec.add(
            "GET",
            "https://example.com/p?q=1&empty=",
            200,
            &[("Cookie".into(), "a=1; b = 2".into())],
            &[("Content-Type".into(), "text/plain".into())],
            b"",
            b"hello",
            "2026-01-01T00:00:00.000+00:00",
            12,
            "self",
            false,
            "OK",
        );
        rec.save().unwrap();
        let saved = HarRecorder::new(&har_str);
        assert_eq!(saved.entries.len(), 1);
        let e = &saved.entries[0];
        assert_eq!(e["startedDateTime"], json!("2026-01-01T00:00:00.000+00:00"));
        assert_eq!(e["request"]["method"], json!("GET"));
        assert_eq!(e["request"]["queryString"], json!([{"name":"q","value":"1"}]));
        assert_eq!(
            e["request"]["cookies"],
            json!([{"name":"a","value":"1"},{"name":"b","value":"2"}])
        );
        assert_eq!(e["response"]["content"]["size"], json!(5));
        assert_eq!(e["response"]["content"]["text"], json!("hello"));
        assert_eq!(e["_seltranbox"]["host"], json!("example.com"));
        assert_eq!(e["_seltranbox"]["path"], json!("/p"));
        let sum = saved.summary();
        assert_eq!(sum["entries"], json!(1));
        assert_eq!(sum["hosts"], json!(["example.com"]));
        let doc: Value = serde_json::from_str(&fs::read_to_string(&har_path).unwrap()).unwrap();
        assert_eq!(doc["log"]["version"], json!("1.2"));
        assert_eq!(doc["log"]["creator"]["name"], json!("SeltranBox"));
        let hs = har_summary(&har_str, 10);
        assert_eq!(hs["exists"], json!(true));
        assert_eq!(hs["items"][0]["status"], json!(200));

        // export jsonl / csv / json
        let rows = json!([{"a":1,"b":{"x":true}},{"a":2}]);
        let p1 = dir.join("out.jsonl");
        let r1 = export(&rows, &p1.to_string_lossy(), "jsonl").unwrap();
        assert_eq!(r1["rows"], json!(2));
        let text = fs::read_to_string(&p1).unwrap();
        assert!(text.lines().count() == 2);
        let p2 = dir.join("out.csv");
        export(&rows, &p2.to_string_lossy(), "csv").unwrap();
        let csv = fs::read_to_string(&p2).unwrap();
        assert!(csv.starts_with("a,b\r\n"));
        let p3 = dir.join("out.json");
        export(&rows, &p3.to_string_lossy(), "json").unwrap();
        let j: Value = serde_json::from_str(&fs::read_to_string(&p3).unwrap()).unwrap();
        assert_eq!(j.as_array().unwrap().len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn netclient_real_local_http() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = b"hello";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nSet-Cookie: sid=abc; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(body);
            }
        });
        let dir = tmp_path("net");
        fs::create_dir_all(&dir).unwrap();
        let ctx = json!({"runDir": dir.to_string_lossy()});
        let policy = Policy::from_context(&ctx);
        assert_eq!(policy.user_agent, UA_DEFAULT);
        let mut client = NetClient::new(policy.clone(), &ctx);
        let res = client
            .request(
                "GET",
                &format!("http://127.0.0.1:{}/x", port),
                RequestOpts::default(),
            )
            .unwrap();
        assert_eq!(res["ok"], json!(true));
        assert_eq!(res["status"], json!(200));
        assert_eq!(res["body"], json!("hello"));
        assert_eq!(res["bytes"], json!(5));
        assert_eq!(res["cookies"]["sid"], json!("abc"));
        assert_eq!(client.har.entries.len(), 1);
        let saved = HarRecorder::new(&policy.har_path);
        assert_eq!(saved.entries.len(), 1);
        assert_eq!(saved.entries[0]["_seltranbox"]["note"], json!("self"));
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_forward_and_har() {
        // 上游 HTTP 服务器
        let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let up_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = b"proxied";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(body);
            }
        });
        let dir = tmp_path("proxy");
        fs::create_dir_all(&dir).unwrap();
        let har = dir.join("proxy.har").to_string_lossy().to_string();
        let ctx = json!({"runDir": dir.to_string_lossy()});
        let policy = Policy::from_context(&ctx);
        let mut proxy = CaptureProxy::new(policy, &har, 0, "127.0.0.1", false).unwrap();
        let pport = proxy.bound_port;
        let info = proxy.start();
        assert_eq!(info["mitm"], json!(false));
        let mut c = TcpStream::connect(("127.0.0.1", pport)).unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/hello HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Connection: close\r\n\r\n",
            up_port, up_port
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = c.read_to_end(&mut resp);
        let resp_s = String::from_utf8_lossy(&resp);
        assert!(resp_s.starts_with("HTTP/1.1 200 OK"));
        assert!(resp_s.ends_with("proxied"));
        let _ = up_thread.join();
        let summary = proxy.stop();
        assert_eq!(summary["entries"], json!(1));
        let saved = HarRecorder::new(&har);
        assert_eq!(saved.entries[0]["response"]["content"]["text"], json!("proxied"));
        assert_eq!(saved.entries[0]["_seltranbox"]["note"], json!("proxy"));
        let _ = fs::remove_dir_all(&dir);
    }
}
