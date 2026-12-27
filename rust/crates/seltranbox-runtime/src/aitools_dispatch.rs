//! AI 工具分派器 —— `seltranbox/runtime/aitools/dispatch.py` + `session.py` 的 Rust 移植。
//!
//! 一次 `call(name, arguments, session_id)` = 一次 AI 工具调用。
//! 结果一律结构化 `{"ok":true,"result":...}` 或 `{"ok":false,"error":{"code","message"}}`，
//! 永不 panic / 不向调用方抛异常。
//!
//! 会话目录：`<work_dir>/ai-sessions/<sessionId>`（空 id → `"default"`）。
//! 布局对齐 Python `AgentSession`：`out/`、`scripts/`、`packages/`、
//! `out/capture.har`、`ca/ca.pem`。

use crate::aitools_spec;
use crate::netcli;
use crate::netservice;
use crate::openmode;
use crate::packer;
use crate::registry;
use crate::scheduler;
use crate::seltranbox::{self, SeltranBoxHost, RUNTIME_VERSION};
use crate::util::{self, RtError, RtResult};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

// --------------------------------------------------------------------------- //
// 会话（AgentSession 语义）
// --------------------------------------------------------------------------- //

fn calls_mutex() -> &'static Mutex<HashMap<String, u64>> {
    static CALLS: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    CALLS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn bump_calls(sid: &str) {
    let mut g = match calls_mutex().lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    *g.entry(sid.to_string()).or_insert(0) += 1;
}

fn get_calls(sid: &str) -> u64 {
    let g = match calls_mutex().lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    *g.get(sid).unwrap_or(&0)
}

fn normalize_sid(session_id: &str) -> String {
    if session_id.is_empty() {
        "default".to_string()
    } else {
        session_id.to_string()
    }
}

fn session_dir(sid: &str) -> PathBuf {
    let raw = seltranbox::work_dir().join("ai-sessions").join(sid);
    std::path::absolute(&raw).unwrap_or(raw)
}

fn ensure_session_dirs(sid: &str) -> PathBuf {
    let d = session_dir(sid);
    for sub in ["out", "scripts", "packages"] {
        let _ = fs::create_dir_all(d.join(sub));
    }
    d
}

fn session_ctx(sid: &str, dir: &Path) -> Value {
    let dir_s = dir.to_string_lossy().to_string();
    let raw = json!({
        "runId": sid,
        "runDir": dir_s,
        "root": dir_s,
        "manifest": {
            "schema": openmode::SCHEMA,
            "id": "ai.session",
            "name": "SeltranBox AI session",
            "version": RUNTIME_VERSION,
            "network": openmode::default_network(),
        },
        "granted": openmode::ALL_CAPS,
        "limits": seltranbox::host_limits(),
        "config": {},
        "openMode": true,
        "unrestricted": true,
    });
    openmode::apply(&raw)
}

fn session_har(dir: &Path) -> String {
    dir.join("out").join("capture.har").to_string_lossy().to_string()
}

fn session_ca(dir: &Path) -> String {
    dir.join("ca").join("ca.pem").to_string_lossy().to_string()
}

/// 对应 Python `AgentSession.as_dict()`。
pub(crate) fn session_dict(session_id: &str) -> Value {
    let sid = normalize_sid(session_id);
    let dir = ensure_session_dirs(&sid);
    let ctx = session_ctx(&sid, &dir);
    let har = session_har(&dir);
    let ca = session_ca(&dir);
    let granted = ctx
        .get("granted")
        .cloned()
        .unwrap_or_else(|| json!(openmode::ALL_CAPS));
    let network = ctx
        .get("manifest")
        .and_then(|m| m.get("network"))
        .cloned()
        .unwrap_or_else(openmode::default_network);
    json!({
        "sessionId": sid,
        "workDir": dir.to_string_lossy(),
        "openMode": openmode::unrestricted(),
        "unrestricted": true,
        "runtimeVersion": RUNTIME_VERSION,
        "schema": openmode::SCHEMA,
        "capabilities": granted,
        "network": network,
        "har": har,
        "harExists": Path::new(&har).is_file(),
        "ca": ca,
        "caExists": Path::new(&ca).is_file(),
        "toolCalls": get_calls(&sid),
    })
}

/// 绝对路径直接用；相对路径落到会话 `out/` 下（自动建父目录）。
fn resolve_path(dir: &Path, p: &str) -> String {
    let path = Path::new(p);
    let target = if path.is_absolute() {
        path.to_path_buf()
    } else {
        dir.join("out").join(path)
    };
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    target.to_string_lossy().to_string()
}

// --------------------------------------------------------------------------- //
// 小工具
// --------------------------------------------------------------------------- //

fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn ok(x: Value) -> Value {
    json!({"ok": true, "result": x})
}

fn err(code: &str, msg: &str) -> Value {
    json!({"ok": false, "error": {"code": code, "message": truncate_chars(msg, 2000)}})
}

fn rand_hex(n: usize) -> String {
    use rand_core::{OsRng, RngCore};
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn b64_encode(raw: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(raw)
}

fn to_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::Bool(b) => Some(if *b { 1 } else { 0 }),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| s.trim().parse::<f64>().ok().map(|f| f as i64)),
        _ => None,
    }
}

fn to_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn arg_truthy(args: &Value, key: &str) -> bool {
    args.get(key).map(util::truthy).unwrap_or(false)
}

fn arg_str_truthy(args: &Value, key: &str) -> Option<String> {
    match args.get(key) {
        Some(v) if util::truthy(v) => Some(util::vstr(v)),
        _ => None,
    }
}

fn arg_raw_or(args: &Value, key: &str, default: &str) -> String {
    match args.get(key) {
        Some(v) if util::truthy(v) => util::vstr(v),
        _ => default.to_string(),
    }
}

fn arg_int(args: &Value, key: &str, default: i64) -> i64 {
    match args.get(key) {
        Some(v) if util::truthy(v) => to_i64(v).unwrap_or(default),
        _ => default,
    }
}

fn arg_float(args: &Value, key: &str, default: f64) -> f64 {
    match args.get(key) {
        Some(v) if util::truthy(v) => to_f64(v).unwrap_or(default),
        _ => default,
    }
}

fn req_str(args: &Value, key: &str) -> RtResult<String> {
    match args.get(key) {
        None => Err(RtError::new("E_BAD_ARGS", format!("缺少参数: {key}"))),
        Some(v) => Ok(util::vstr(v)),
    }
}

// --------------------------------------------------------------------------- //
// 错误聚合：把 netcli 的 `{ok,result}` 原样返回
// --------------------------------------------------------------------------- //

fn net(op: &str, args: &Value, ctx: &Value) -> Value {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        netcli::dispatch(op, args, ctx)
    })) {
        Ok(v) => v,
        Err(_) => err("E_INTERNAL", "netcli panic"),
    }
}

// --------------------------------------------------------------------------- //
// 文件编码 / 时间
// --------------------------------------------------------------------------- //

fn decode_text(raw: &[u8], encoding: &str) -> Option<String> {
    let enc = encoding.trim().to_ascii_lowercase().replace('_', "-");
    match enc.as_str() {
        "" | "utf-8" | "utf8" => String::from_utf8(raw.to_vec()).ok(),
        "ascii" | "us-ascii" => {
            if raw.iter().all(|b| *b < 0x80) {
                Some(String::from_utf8_lossy(raw).into_owned())
            } else {
                None
            }
        }
        "latin-1" | "latin1" | "iso-8859-1" => {
            Some(raw.iter().map(|b| *b as char).collect::<String>())
        }
        _ => String::from_utf8(raw.to_vec()).ok(),
    }
}

fn encode_text(text: &str, encoding: &str) -> RtResult<Vec<u8>> {
    let enc = encoding.trim().to_ascii_lowercase().replace('_', "-");
    match enc.as_str() {
        "" | "utf-8" | "utf8" => Ok(text.as_bytes().to_vec()),
        "ascii" | "us-ascii" => {
            if text.is_ascii() {
                Ok(text.as_bytes().to_vec())
            } else {
                Err(RtError::internal("UnicodeEncodeError: ascii 编码失败"))
            }
        }
        "latin-1" | "latin1" | "iso-8859-1" => {
            let mut out = Vec::with_capacity(text.len());
            for ch in text.chars() {
                let cp = ch as u32;
                if cp > 255 {
                    return Err(RtError::internal("UnicodeEncodeError: latin-1 编码失败"));
                }
                out.push(cp as u8);
            }
            Ok(out)
        }
        other => Err(RtError::internal(format!("LookupError: unknown encoding: {other}"))),
    }
}

fn mtime_ms(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn mode_octal(meta: &fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        format!("0o{:o}", meta.permissions().mode())
    }
    #[cfg(windows)]
    {
        let m = if meta.is_dir() {
            0o40777
        } else if meta.permissions().readonly() {
            0o100444
        } else {
            0o100666
        };
        format!("0o{:o}", m)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        "0o100644".to_string()
    }
}

// --------------------------------------------------------------------------- //
// 默认 manifest / 收集运行产物
// --------------------------------------------------------------------------- //

fn default_manifest(sid: &str) -> Value {
    json!({
        "schema": seltranbox::CURRENT_SCHEMA,
        "id": format!("ai.script.{sid}"),
        "name": format!("AI script {sid}"),
        "version": "1.0.0",
        "description": "generated by script.exec / package.buildFromFiles",
        "engine": {"lang": "javascript", "minRuntime": RUNTIME_VERSION, "profile": "es6"},
        "main": "main.js",
        "capabilities": openmode::ALL_CAPS,
        "optionalCapabilities": [],
        "permissions": [],
        "limits": seltranbox::host_limits(),
        "lifecycle": {"restartOnCrash": false, "maxRestarts": 0, "keepAlive": false},
        "config": {"defaults": "config/default.json", "userEditable": true},
        "network": openmode::default_network(),
        "build": {"apk": {"enabled": false}},
    })
}

fn walk_files(dir: &Path, acc: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk_files(&p, acc);
            } else if p.is_file() {
                acc.push(p);
            }
        }
    }
}

fn rel_unix(base: &Path, p: &Path) -> String {
    match p.strip_prefix(base) {
        Ok(r) => r
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("/"),
        Err(_) => p.to_string_lossy().replace('\\', "/"),
    }
}

fn collect_out(run_id: &str) -> Value {
    let mut out = Map::new();
    if run_id.is_empty() {
        return Value::Object(out);
    }
    let base = registry::runs_dir().join(run_id);
    if !base.is_dir() {
        return Value::Object(out);
    }
    let roots = [base.join("pkg").join("out"), base.join("out")];
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let mut files: Vec<PathBuf> = Vec::new();
        walk_files(&root, &mut files);
        files.sort_by(|a, b| {
            a.to_string_lossy()
                .to_lowercase()
                .cmp(&b.to_string_lossy().to_lowercase())
        });
        for p in files {
            let rel = rel_unix(&base, &p);
            match fs::read(&p) {
                Ok(raw) => match String::from_utf8(raw) {
                    Ok(text) => {
                        out.insert(rel, Value::String(text));
                    }
                    Err(e) => {
                        let raw = e.into_bytes();
                        out.insert(
                            rel,
                            json!({"base64": b64_encode(&raw), "bytes": raw.len()}),
                        );
                    }
                },
                Err(e) => {
                    out.insert(rel, json!({"error": truncate_chars(&e.to_string(), 200)}));
                }
            }
        }
    }
    Value::Object(out)
}

// --------------------------------------------------------------------------- //
// HAR 读取
// --------------------------------------------------------------------------- //

fn har_file(session_dir: &Path, args: &Value) -> String {
    let p = arg_str_truthy(args, "path")
        .or_else(|| arg_str_truthy(args, "har"))
        .unwrap_or_else(|| session_har(session_dir));
    resolve_path(session_dir, &p)
}

fn har_full(path: &str, limit: i64) -> Value {
    let p = Path::new(path);
    if !p.is_file() {
        return json!({"exists": false, "path": path, "entries": 0, "items": []});
    }
    let text = match fs::read_to_string(p) {
        Ok(t) => t,
        Err(e) => {
            return json!({
                "exists": true, "path": path, "entries": 0, "items": [],
                "parseError": truncate_chars(&e.to_string(), 300)
            });
        }
    };
    let root: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "exists": true, "path": path, "entries": 0, "items": [],
                "parseError": truncate_chars(&e.to_string(), 300)
            });
        }
    };
    let entries: Vec<Value> = root
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|e| e.as_array())
        .cloned()
        .unwrap_or_default();
    let total = entries.len();
    let items: Vec<Value> = if limit <= 0 {
        entries
    } else {
        entries.into_iter().take(limit as usize).collect()
    };
    let bytes = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    json!({
        "exists": true,
        "path": netservice::abs_path_str(path),
        "total": total,
        "returned": items.len(),
        "bytes": bytes,
        "entries": items,
    })
}

fn har_summary(path: &str, limit: i64) -> Value {
    netservice::har_summary(path, if limit > 0 { limit } else { 1_000_000_000 })
}

// --------------------------------------------------------------------------- //
// HTML 工具：html 参数优先，否则按 url 抓取
// --------------------------------------------------------------------------- //

fn html_of(args: &Value, ctx: &Value) -> RtResult<(String, Option<String>)> {
    if let Some(v) = args.get("html") {
        if !v.is_null() {
            return Ok((util::vstr(v), None));
        }
    }
    let url = match args.get("url") {
        Some(v) if util::truthy(v) => util::vstr(v),
        _ => String::new(),
    };
    if url.is_empty() {
        return Err(RtError::new("E_INTERNAL", "ValueError: 需要 html 或 url"));
    }
    let r = net("crawler.fetch", &json!({"url": url}), ctx);
    if !util::err_is_ok(&r) {
        let e = r.get("error").cloned().unwrap_or(json!({}));
        let code = e.get("code").and_then(|v| v.as_str()).unwrap_or("E_FETCH");
        let msg = e.get("message").and_then(|v| v.as_str()).unwrap_or("");
        return Err(RtError::new(
            "E_INTERNAL",
            format!("RuntimeError: {}: {}", code, msg),
        ));
    }
    let res = r.get("result").cloned().unwrap_or(json!({}));
    let body = res
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let fetched = res.get("url").and_then(|v| v.as_str()).map(|s| s.to_string());
    Ok((body, fetched))
}

// --------------------------------------------------------------------------- //
// files.*
// --------------------------------------------------------------------------- //

fn glob_seg_to_regex(seg: &str) -> Option<regex::Regex> {
    let mut re = String::from("^");
    let chars: Vec<char> = seg.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                re.push_str(".*");
                i += 1;
            }
            '?' => {
                re.push('.');
                i += 1;
            }
            '[' => {
                let mut j = i + 1;
                if j < chars.len() && (chars[j] == '!' || chars[j] == '^') {
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                let mut end = None;
                while j < chars.len() {
                    if chars[j] == ']' {
                        end = Some(j);
                        break;
                    }
                    j += 1;
                }
                if let Some(e) = end {
                    let content: String = chars[i + 1..e].iter().collect();
                    if content.is_empty() {
                        re.push_str("\\[");
                    } else {
                        re.push('[');
                        let mut cs = content.as_str();
                        if let Some(rest) = cs.strip_prefix('!') {
                            re.push('^');
                            cs = rest;
                        } else if let Some(rest) = cs.strip_prefix('^') {
                            re.push_str("\\^");
                            cs = rest;
                        }
                        for ch in cs.chars() {
                            match ch {
                                '\\' => re.push_str("\\\\"),
                                '[' => re.push_str("\\["),
                                _ => re.push(ch),
                            }
                        }
                        re.push(']');
                    }
                    i = e + 1;
                } else {
                    re.push_str("\\[");
                    i += 1;
                }
            }
            c => {
                re.push_str(&regex::escape(&c.to_string()));
                i += 1;
            }
        }
    }
    re.push('$');
    regex::RegexBuilder::new(&re)
        .case_insensitive(cfg!(windows))
        .build()
        .ok()
}

enum SegMatcher {
    DoubleStar,
    Literal(String),
    Regex(regex::Regex),
}

fn build_matchers(segs: &[String]) -> Vec<SegMatcher> {
    segs.iter()
        .map(|s| {
            if s == "**" {
                SegMatcher::DoubleStar
            } else if !s.contains(['*', '?', '[']) {
                SegMatcher::Literal(s.clone())
            } else {
                match glob_seg_to_regex(s) {
                    Some(r) => SegMatcher::Regex(r),
                    None => SegMatcher::Literal(s.clone()),
                }
            }
        })
        .collect()
}

fn file_name_of(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn collect_descendants(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let name = file_name_of(&child);
            if name.starts_with('.') {
                continue;
            }
            out.push(child.clone());
            if child.is_dir() {
                collect_descendants(&child, out);
            }
        }
    }
}

fn glob_walk(
    cur: &Path,
    segs: &[String],
    matchers: &[SegMatcher],
    idx: usize,
    recursive: bool,
    out: &mut Vec<PathBuf>,
) {
    if idx >= segs.len() || idx >= matchers.len() {
        return;
    }
    let seg = &segs[idx];
    let is_last = idx + 1 == segs.len();

    if let SegMatcher::DoubleStar = matchers[idx] {
        if recursive {
            if is_last {
                collect_descendants(cur, out);
            } else {
                // 0 层：直接匹配后续段
                glob_walk(cur, segs, matchers, idx + 1, recursive, out);
                // 1+ 层：进入每个非隐藏子目录继续匹配
                if let Ok(rd) = fs::read_dir(cur) {
                    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                    children.sort();
                    for child in children {
                        let name = file_name_of(&child);
                        if name.starts_with('.') && !seg.starts_with('.') {
                            continue;
                        }
                        if child.is_dir() {
                            glob_walk(&child, segs, matchers, idx, recursive, out);
                        }
                    }
                }
            }
            return;
        }
        // recursive=false：Python 把 ** 当普通 *
    }

    if seg == ".." {
        let up = cur.join("..");
        if is_last {
            out.push(up);
        } else {
            glob_walk(&up, segs, matchers, idx + 1, recursive, out);
        }
        return;
    }

    let rd = match fs::read_dir(cur) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let name = file_name_of(&child);
        if name.starts_with('.') && !seg.starts_with('.') && seg != "**" {
            continue;
        }
        if name.starts_with('.') && seg == "**" {
            continue;
        }
        let matched = match &matchers[idx] {
            SegMatcher::Literal(l) => {
                if cfg!(windows) {
                    name.eq_ignore_ascii_case(l)
                } else {
                    &name == l
                }
            }
            SegMatcher::Regex(r) => r.is_match(&name),
            SegMatcher::DoubleStar => !name.is_empty(),
        };
        if !matched {
            continue;
        }
        if is_last {
            out.push(child);
        } else if child.is_dir() {
            glob_walk(&child, segs, matchers, idx + 1, recursive, out);
        }
    }
}

fn glob_paths(root: &Path, pattern: &str, recursive: bool) -> Vec<PathBuf> {
    let pat = pattern.replace('\\', "/");
    let mut out: Vec<PathBuf> = Vec::new();
    if pat.is_empty() {
        return out;
    }
    let p = Path::new(&pat);
    if p.is_absolute() {
        let comps: Vec<std::path::Component> = p.components().collect();
        let mut base = PathBuf::new();
        let mut start = 0usize;
        for (i, c) in comps.iter().enumerate() {
            match c {
                std::path::Component::Prefix(_) => {
                    base.push(c.as_os_str());
                }
                std::path::Component::RootDir => {
                    base.push(c.as_os_str());
                    start = i + 1;
                }
                _ => break,
            }
        }
        if base.as_os_str().is_empty() {
            base.push(std::path::MAIN_SEPARATOR.to_string());
        }
        let segs: Vec<String> = comps[start..]
            .iter()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .filter(|s| !s.is_empty() && s != ".")
            .collect();
        let matchers = build_matchers(&segs);
        glob_walk(&base, &segs, &matchers, 0, recursive, &mut out);
    } else {
        let segs: Vec<String> = pat
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .map(|s| s.to_string())
            .collect();
        if segs.is_empty() {
            return out;
        }
        let matchers = build_matchers(&segs);
        glob_walk(root, &segs, &matchers, 0, recursive, &mut out);
    }
    out.sort_by(|a, b| a.to_string_lossy().cmp(&b.to_string_lossy()));
    out.dedup();
    out
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let s = e.path();
        let d = dst.join(e.file_name());
        if s.is_dir() {
            copy_dir_all(&s, &d)?;
        } else {
            let _ = fs::copy(&s, &d)?;
        }
    }
    Ok(())
}

fn move_path(src: &Path, dest: &Path) -> std::io::Result<()> {
    let final_dest = if dest.is_dir() {
        dest.join(src.file_name().unwrap_or_default())
    } else {
        dest.to_path_buf()
    };
    if final_dest.is_file() {
        let _ = fs::remove_file(&final_dest);
    }
    match fs::rename(src, &final_dest) {
        Ok(_) => Ok(()),
        Err(_) => {
            if src.is_dir() {
                copy_dir_all(src, &final_dest)?;
                fs::remove_dir_all(src)
            } else {
                fs::copy(src, &final_dest)?;
                fs::remove_file(src)
            }
        }
    }
}

fn files_call(name: &str, args: &Value, dir: &Path) -> RtResult<Value> {
    let p_opt = args
        .get("path")
        .map(|v| resolve_path(dir, &util::vstr(v)));

    if name == "files.read" {
        let p = p_opt
            .clone()
            .ok_or_else(|| RtError::new("E_BAD_ARGS", "缺少参数: path"))?;
        if !Path::new(&p).is_file() {
            return Ok(err("E_NOT_FOUND", &format!("文件不存在: {p}")));
        }
        let mut raw = fs::read(&p)?;
        let max_b = arg_int(args, "maxBytes", 0);
        if max_b > 0 && raw.len() > max_b as usize {
            raw.truncate(max_b as usize);
        }
        let enc = arg_raw_or(args, "encoding", "utf-8");
        return Ok(match decode_text(&raw, &enc) {
            Some(text) => ok(json!({"path": p, "bytes": raw.len(), "text": text})),
            None => ok(json!({"path": p, "bytes": raw.len(), "base64": b64_encode(&raw)})),
        });
    }
    if name == "files.write" {
        let p = p_opt
            .clone()
            .ok_or_else(|| RtError::new("E_BAD_ARGS", "缺少参数: path"))?;
        let raw: Vec<u8> = match args.get("contentBase64") {
            Some(v) if !v.is_null() => base64::engine::general_purpose::STANDARD
                .decode(util::vstr(v).as_bytes())
                .map_err(|e| RtError::new("E_INTERNAL", format!("binascii.Error: {e}")))?,
            _ => {
                let content = match args.get("content") {
                    Some(v) if util::truthy(v) => util::vstr(v),
                    _ => String::new(),
                };
                let enc = arg_raw_or(args, "encoding", "utf-8");
                encode_text(&content, &enc)?
            }
        };
        let target = Path::new(&p);
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let append = args.get("append").map(util::truthy).unwrap_or(false);
        if append {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new().create(true).append(true).open(target)?;
            f.write_all(&raw)?;
        } else {
            fs::write(target, &raw)?;
        }
        return Ok(ok(json!({"path": p, "bytes": raw.len(), "written": true})));
    }
    if name == "files.list" {
        let p = p_opt
            .clone()
            .ok_or_else(|| RtError::new("E_BAD_ARGS", "缺少参数: path"))?;
        let root = Path::new(&p);
        if !root.is_dir() {
            return Ok(err("E_NOT_FOUND", &format!("目录不存在: {p}")));
        }
        let pat = arg_raw_or(args, "pattern", "**/*");
        let recursive = match args.get("recursive") {
            None => true,
            Some(v) => util::truthy(v),
        };
        let paths = glob_paths(root, &pat, recursive);
        let mut rows: Vec<Value> = Vec::new();
        for q in paths {
            let meta = match fs::metadata(&q) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let is_dir = meta.is_dir();
            rows.push(json!({
                "path": q.to_string_lossy(),
                "rel": rel_unix(root, &q),
                "dir": is_dir,
                "bytes": if is_dir { 0 } else { meta.len() },
                "mtimeMs": mtime_ms(&meta),
            }));
        }
        return Ok(ok(json!({"path": p, "count": rows.len(), "items": rows})));
    }
    if name == "files.info" {
        let p = p_opt
            .clone()
            .ok_or_else(|| RtError::new("E_BAD_ARGS", "缺少参数: path"))?;
        let path = Path::new(&p);
        if !path.exists() {
            return Ok(err("E_NOT_FOUND", &format!("路径不存在: {p}")));
        }
        let meta = fs::metadata(path)?;
        return Ok(ok(json!({
            "path": p,
            "exists": true,
            "dir": meta.is_dir(),
            "bytes": meta.len(),
            "mtimeMs": mtime_ms(&meta),
            "mode": mode_octal(&meta),
        })));
    }
    if name == "files.delete" {
        let p = p_opt
            .clone()
            .ok_or_else(|| RtError::new("E_BAD_ARGS", "缺少参数: path"))?;
        let path = Path::new(&p);
        if path.is_dir() {
            let recursive = match args.get("recursive") {
                None => true,
                Some(v) => util::truthy(v),
            };
            if recursive {
                let _ = fs::remove_dir_all(path);
            } else {
                fs::remove_dir(path)?;
            }
        } else if path.is_file() {
            fs::remove_file(path)?;
        }
        return Ok(ok(json!({"path": p, "deleted": true})));
    }
    if name == "files.mkdir" {
        let p = p_opt
            .clone()
            .ok_or_else(|| RtError::new("E_BAD_ARGS", "缺少参数: path"))?;
        fs::create_dir_all(&p)?;
        return Ok(ok(json!({"path": p, "created": true})));
    }
    if name == "files.copy" || name == "files.move" {
        let src = resolve_path(dir, &req_str(args, "src")?);
        let dest = resolve_path(dir, &req_str(args, "dest")?);
        let src_path = Path::new(&src);
        let dest_path = Path::new(&dest);
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if name == "files.move" {
            move_path(src_path, dest_path)?;
        } else if src_path.is_dir() {
            copy_dir_all(src_path, dest_path)?;
        } else {
            let target = if dest_path.is_dir() {
                dest_path.join(src_path.file_name().unwrap_or_default())
            } else {
                dest_path.to_path_buf()
            };
            fs::copy(src_path, &target)?;
        }
        return Ok(ok(json!({"src": src, "dest": dest, "done": true})));
    }
    Ok(err("E_UNKNOWN_TOOL", name))
}

// --------------------------------------------------------------------------- //
// script.exec
// --------------------------------------------------------------------------- //

fn script_exec_tool(args: &Value, dir: &Path) -> RtResult<Value> {
    let mut files: Map<String, Value> = match args.get("files") {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    let mut code = match args.get("code") {
        Some(v) if util::truthy(v) => util::vstr(v),
        _ => String::new(),
    };
    if let Some(main_v) = files.remove("main.js") {
        let s = util::vstr(&main_v);
        if !s.is_empty() {
            code = s;
        }
    }
    if code.trim().is_empty() {
        return Ok(err(
            "E_BAD_ARGS",
            "code 不能为空（或 files 里提供 main.js）",
        ));
    }

    let sid8 = rand_hex(4);
    let d = dir.join("scripts").join(&sid8);
    let _ = fs::create_dir_all(d.join("config"));
    let mut manifest = default_manifest(&sid8);
    if let Some(Value::Object(mm)) = args.get("manifest") {
        for (k, v) in mm {
            manifest[k] = v.clone();
        }
    }
    if let Some(mv) = files.remove("manifest.json") {
        let s = util::vstr(&mv);
        if let Ok(Value::Object(mm)) = serde_json::from_str::<Value>(&s) {
            for (k, v) in mm {
                manifest[k] = v;
            }
        }
    }
    util::write_json(d.join("manifest.json"), &manifest)?;
    fs::write(d.join("main.js"), code.as_bytes())?;
    let cfg = match args.get("config") {
        Some(v) if util::truthy(v) => v.clone(),
        _ => json!({}),
    };
    util::write_json(d.join("config").join("default.json"), &cfg)?;

    for (rel_raw, content) in files {
        let rel = rel_raw
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        if rel.is_empty() || rel.starts_with("..") {
            continue;
        }
        let p = d.join(&rel);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let text = match &content {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other).unwrap_or_else(|_| "null".to_string()),
        };
        fs::write(&p, text.as_bytes())?;
    }

    let pkg = dir
        .join("scripts")
        .join(format!("{sid8}.sbox"))
        .to_string_lossy()
        .to_string();
    packer::build_package(&d.to_string_lossy(), &pkg, None, None)?;
    if arg_truthy(args, "dryRun") {
        return Ok(ok(json!({
            "package": pkg,
            "state": "DRY_RUN",
            "apis": ["console/$sb", "net.*", "crawler.*", "capture.*", "shell.exec",
                     "files.*", "storage.*", "ui.*", "input.*", "screen.*", "app.*",
                     "device.*", "threads.*", "events.*", "floaty.*", "engines.*",
                     "require(任意模块)"],
            "manifest": manifest,
        })));
    }
    let host = SeltranBoxHost::new()?;
    let timeout = arg_int(args, "timeoutMs", 0);
    let mut res = host.run(&pkg, None, None, None, false, Some(timeout), true)?;
    let run_id = res
        .get("runId")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let out = collect_out(&run_id);
    let caps = manifest.get("capabilities").cloned().unwrap_or(json!([]));
    let network = manifest.get("network").cloned().unwrap_or(Value::Null);
    if let Value::Object(ref mut m) = res {
        m.insert("package".into(), json!(pkg));
        m.insert("out".into(), out);
        m.insert("manifest".into(), json!({"capabilities": caps, "network": network}));
    }
    Ok(ok(res))
}

// --------------------------------------------------------------------------- //
// schedule.add 补丁（Rust scheduler.add 未接收 key/pubkey/allowNet/allowShell）
// --------------------------------------------------------------------------- //

fn patch_schedule_item(id: &str, args: &Value) -> Option<Value> {
    let p = registry::work_dir().join("schedules.json");
    let text = fs::read_to_string(&p).ok()?;
    let mut arr = match serde_json::from_str::<Value>(&text).ok()? {
        Value::Array(a) => a,
        _ => return None,
    };
    let mut updated = None;
    for it in arr.iter_mut() {
        if it.get("id").and_then(|v| v.as_str()) != Some(id) {
            continue;
        }
        if let Some(m) = it.as_object_mut() {
            m.insert(
                "key".into(),
                args.get("key").cloned().unwrap_or(Value::Null),
            );
            m.insert(
                "pubkey".into(),
                args.get("pubkey").cloned().unwrap_or(Value::Null),
            );
            m.insert("allowNet".into(), json!(true));
            m.insert("allowShell".into(), json!(true));
        }
        updated = Some(it.clone());
        break;
    }
    let _ = util::write_json(&p, &Value::Array(arr));
    updated
}

// --------------------------------------------------------------------------- //
// call / call_many
// --------------------------------------------------------------------------- //

/// 执行一个工具调用。永不 panic / 不抛异常。
pub fn call(name: &str, arguments: &Value, session_id: &str) -> Value {
    let sid = normalize_sid(session_id);
    let dir = ensure_session_dirs(&sid);
    bump_calls(&sid);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch_inner(name, arguments, &sid, &dir)
    }));
    match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => err(&e.code, &e.message),
        Err(_) => err("E_INTERNAL", "内部错误（panic 已拦截）"),
    }
}

fn dispatch_inner(name: &str, arguments: &Value, sid: &str, dir: &Path) -> RtResult<Value> {
    if !aitools_spec::has_tool(name) {
        return Ok(err(
            "E_UNKNOWN_TOOL",
            &format!(
                "未知工具: {}（用 tools.list 查看 {} 个工具）",
                name,
                aitools_spec::TOOL_COUNT
            ),
        ));
    }
    let args: Value = match arguments {
        Value::Object(m) => Value::Object(m.clone()),
        _ => json!({}),
    };
    let ctx = session_ctx(sid, dir);

    // ---------------- 脚本 / 固定脚本包 ---------------- //
    if name == "script.exec" {
        return script_exec_tool(&args, dir);
    }
    if name == "script.runPackage" {
        let pkg = req_str(&args, "package")?;
        let key = arg_str_truthy(&args, "key");
        let pubkey = arg_str_truthy(&args, "pubkey");
        let config_path = arg_str_truthy(&args, "config");
        let dry = arg_truthy(&args, "dryRun");
        let timeout = match args.get("timeoutMs") {
            None | Some(Value::Null) => None,
            Some(v) => to_i64(v),
        };
        let host = SeltranBoxHost::new()?;
        let mut r = host.run(
            &pkg,
            key.as_deref(),
            pubkey.as_deref(),
            config_path.as_deref(),
            dry,
            timeout,
            true,
        )?;
        let run_id = r
            .get("runId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let out = collect_out(&run_id);
        if let Value::Object(ref mut m) = r {
            m.insert("out".into(), out);
        }
        return Ok(ok(r));
    }
    if name == "package.new" {
        let dest = req_str(&args, "dest")?;
        let id = arg_str_truthy(&args, "id");
        let nm = arg_str_truthy(&args, "name");
        let host = SeltranBoxHost::new()?;
        let out_dest = host.new_package(&dest, id.as_deref(), nm.as_deref())?;
        return Ok(ok(json!({"dest": out_dest})));
    }
    if name == "package.pack" {
        let src = req_str(&args, "src")?;
        let out_path = resolve_path(dir, &req_str(&args, "out")?);
        let key = arg_str_truthy(&args, "key");
        let privkey = arg_str_truthy(&args, "privkey");
        let host = SeltranBoxHost::new()?;
        let r = host.pack(&src, &out_path, key.as_deref(), privkey.as_deref())?;
        return Ok(ok(r));
    }
    if name == "package.buildFromFiles" {
        let mut entries: Map<String, Value> = match args.get("entries") {
            Some(Value::Object(m)) => m.clone(),
            _ => Map::new(),
        };
        if !entries.contains_key("manifest.json") {
            let mut m = default_manifest(&rand_hex(4));
            if let Some(Value::Object(mm)) = args.get("manifest") {
                for (k, v) in mm {
                    m[k] = v.clone();
                }
            }
            let text = serde_json::to_string_pretty(&m).unwrap_or_else(|_| "{}".to_string());
            entries.insert("manifest.json".into(), Value::String(text));
        }
        if !entries.contains_key("main.js") {
            entries.insert(
                "main.js".into(),
                Value::String("// 自写脚本包入口\nconsole.log('hello');\n".to_string()),
            );
        }
        let out_path = resolve_path(dir, &req_str(&args, "out")?);
        let r = packer::build_from_files(&entries, &out_path)?;
        return Ok(ok(r));
    }
    if name == "package.verify" {
        let pkg = req_str(&args, "package")?;
        let key = arg_str_truthy(&args, "key");
        let pubkey = arg_str_truthy(&args, "pubkey");
        let host = SeltranBoxHost::new()?;
        let r = host.verify(&pkg, key.as_deref(), pubkey.as_deref())?;
        return Ok(ok(r));
    }
    if name == "package.info" {
        let pkg = req_str(&args, "package")?;
        let host = SeltranBoxHost::new()?;
        let r = host.info(&pkg)?;
        return Ok(ok(r));
    }
    if name == "package.unpack" {
        let pkg = req_str(&args, "package")?;
        let dest = resolve_path(dir, &req_str(&args, "dest")?);
        let key = arg_str_truthy(&args, "key");
        let pubkey = arg_str_truthy(&args, "pubkey");
        let (m, files, sig) = packer::unpack(&pkg, &dest, key.as_deref(), pubkey.as_deref())?;
        return Ok(ok(json!({
            "dest": dest,
            "manifest": m,
            "files": files,
            "signature": sig,
            "count": files.len(),
        })));
    }

    // ---------------- 运行实例 ---------------- //
    if name == "run.ps" {
        let limit = arg_int(&args, "limit", 20).max(0) as usize;
        let alive_only = arg_truthy(&args, "aliveOnly");
        return Ok(ok(Value::Array(registry::list_runs(limit, alive_only))));
    }
    if name == "run.stop" {
        let run_id = req_str(&args, "runId")?;
        let grace = arg_float(&args, "grace", 3.0);
        return Ok(ok(registry::stop(&run_id, grace)));
    }
    if name == "run.logs" {
        let run_id = req_str(&args, "runId")?;
        let since = arg_int(&args, "since", 0);
        let level = args
            .get("level")
            .filter(|v| util::truthy(v))
            .map(util::vstr);
        let rows = registry::read_log(&run_id, since, level.as_deref(), Some(1_000_000_000));
        let total = rows.as_array().map(|a| a.len()).unwrap_or(0);
        let tail = arg_int(&args, "tail", 0);
        let lines: Value = if tail <= 0 {
            rows
        } else {
            let arr = rows.as_array().cloned().unwrap_or_default();
            let n = (tail as usize).min(arr.len());
            Value::Array(arr[arr.len() - n..].to_vec())
        };
        return Ok(ok(json!({"runId": run_id, "total": total, "lines": lines})));
    }
    if name == "run.clean" {
        let keep = arg_int(&args, "keep", 3).max(0) as usize;
        return Ok(ok(registry::clean(keep)));
    }
    if name == "run.info" {
        let run_id = req_str(&args, "runId")?;
        return match registry::get_record(&run_id) {
            Some(rec) => Ok(ok(rec)),
            None => Ok(err("E_NOT_FOUND", "没有该运行记录")),
        };
    }

    // ---------------- HTTP / WebSocket ---------------- //
    if name == "http.request" {
        return Ok(net("net.http", &args, &ctx));
    }
    if name == "http.fetch" {
        let mut m = Map::new();
        m.insert("method".into(), json!("GET"));
        if let Value::Object(am) = &args {
            for (k, v) in am {
                m.insert(k.clone(), v.clone());
            }
        }
        return Ok(net("net.http", &Value::Object(m), &ctx));
    }
    if name == "http.check" {
        return Ok(net(
            "net.check",
            &json!({"url": args.get("url").cloned().unwrap_or(Value::Null)}),
            &ctx,
        ));
    }
    if name == "http.robots" {
        let url = arg_raw_or(&args, "url", "");
        let (scheme, netloc) = split_url_authority(&url);
        let robots = format!("{scheme}://{netloc}/robots.txt");
        let timeout = match args.get("timeoutMs") {
            Some(v) if util::truthy(v) => v.clone(),
            _ => json!(15000),
        };
        let r = net(
            "net.http",
            &json!({"method": "GET", "url": robots, "timeoutMs": timeout}),
            &ctx,
        );
        let ok_r = util::err_is_ok(&r);
        let res = r.get("result").cloned().unwrap_or(json!({}));
        let body = if ok_r {
            res.get("body").cloned().unwrap_or(json!(""))
        } else {
            json!("")
        };
        let status = if ok_r {
            res.get("status").cloned().unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        return Ok(ok(json!({
            "url": url,
            "robotsUrl": robots,
            "status": status,
            "content": body,
            "allowed": true,
            "enforced": false,
            "note": "引擎不据此拦截任何请求",
        })));
    }
    if name == "http.download" {
        let mut m = Map::new();
        m.insert("method".into(), json!("GET"));
        if let Value::Object(am) = &args {
            for (k, v) in am {
                m.insert(k.clone(), v.clone());
            }
        }
        let r = net("net.http", &Value::Object(m), &ctx);
        if !util::err_is_ok(&r) {
            return Ok(r);
        }
        let out_path = resolve_path(dir, &req_str(&args, "out")?);
        let res = r.get("result").cloned().unwrap_or(json!({}));
        let b64 = res
            .get("bodyBase64")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| RtError::internal(format!("bodyBase64 解码失败: {e}")))?;
        fs::write(&out_path, &raw)?;
        return Ok(ok(json!({
            "url": args.get("url").cloned().unwrap_or(Value::Null),
            "path": out_path,
            "bytes": raw.len(),
            "status": res.get("status").cloned().unwrap_or(Value::Null),
            "headers": res.get("headers").cloned().unwrap_or(json!({})),
        })));
    }
    if name == "ws.exchange" {
        return Ok(net("net.ws", &args, &ctx));
    }

    // ---------------- HTML / 爬虫 ---------------- //
    if matches!(
        name,
        "html.select" | "html.extract" | "html.links" | "html.table" | "html.text" | "html.regex"
    ) {
        let (html, fetched) = html_of(&args, &ctx)?;
        let mut a = match &args {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        a.insert("html".into(), json!(html));
        if name == "html.regex" && !a.contains_key("text") {
            a.insert("text".into(), json!(html));
        }
        let op = match name {
            "html.select" => "crawler.select",
            "html.extract" => "crawler.extract",
            "html.links" => "crawler.links",
            "html.table" => "crawler.table",
            "html.text" => "crawler.text",
            _ => "crawler.regex",
        };
        let mut r = net(op, &Value::Object(a), &ctx);
        if let Some(f) = fetched {
            if !f.is_empty() {
                if let Value::Object(ref mut rm) = r {
                    rm.insert("fetchedFrom".into(), json!(f));
                }
            }
        }
        if arg_truthy(&args, "out") && util::err_is_ok(&r) {
            let out_path = resolve_path(dir, &arg_raw_or(&args, "out", ""));
            let res = r.get("result").cloned().unwrap_or(Value::Null);
            let rows = match res {
                Value::Array(_) => res,
                other => json!([other]),
            };
            let fmt = arg_raw_or(&args, "format", "jsonl");
            let exp = netservice::export(&rows, &out_path, &fmt)?;
            if let Value::Object(ref mut rm) = r {
                rm.insert("export".into(), exp);
            }
        }
        return Ok(r);
    }
    if name == "crawler.fetch" {
        return Ok(net("crawler.fetch", &args, &ctx));
    }
    if name == "crawler.crawl" {
        let mut a = match &args {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        let has_url = a.get("url").map(util::truthy).unwrap_or(false);
        let has_start = a.get("start").map(util::truthy).unwrap_or(false);
        if has_url && !has_start {
            a.insert("start".into(), a.get("url").cloned().unwrap_or(Value::Null));
        }
        if a.get("out").map(util::truthy).unwrap_or(false) {
            let p = resolve_path(dir, &a.get("out").map(util::vstr).unwrap_or_default());
            a.insert("out".into(), json!(p));
        }
        return Ok(net("crawler.crawl", &Value::Object(a), &ctx));
    }
    if name == "crawler.export" || name == "data.export" {
        let rows = match args.get("rows") {
            Some(v) if util::truthy(v) => v.clone(),
            _ => json!([]),
        };
        let out_path = resolve_path(dir, &req_str(&args, "out")?);
        let fmt = arg_raw_or(&args, "format", "jsonl");
        let r = netservice::export(&rows, &out_path, &fmt)?;
        return Ok(ok(r));
    }

    // ---------------- 完整抓包 ---------------- //
    if name == "capture.start" {
        let mut a = match &args {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        let out_truthy = a.get("out").map(util::truthy).unwrap_or(false);
        let har_truthy = a.get("har").map(util::truthy).unwrap_or(false);
        if out_truthy && !har_truthy {
            let out_s = a.remove("out").map(|v| util::vstr(&v)).unwrap_or_default();
            let p = resolve_path(dir, &out_s);
            a.insert("har".into(), json!(p));
        } else if har_truthy {
            let h = a.get("har").map(util::vstr).unwrap_or_default();
            let p = resolve_path(dir, &h);
            a.insert("har".into(), json!(p));
        } else {
            a.insert("har".into(), json!(session_har(dir)));
        }
        if arg_int(&args, "port", 0) == 0 {
            if let Ok(l) = TcpListener::bind("127.0.0.1:0") {
                if let Ok(addr) = l.local_addr() {
                    a.insert("port".into(), json!(addr.port()));
                }
            }
        }
        return Ok(net("capture.start", &Value::Object(a), &ctx));
    }
    if name == "capture.stop" {
        return Ok(net("capture.stop", &json!({}), &ctx));
    }
    if name == "capture.status" {
        let mut r = net("capture.status", &json!({}), &ctx);
        if util::err_is_ok(&r) {
            let ca = session_ca(dir);
            let exists = Path::new(&ca).is_file();
            if let Value::Object(ref mut rm) = r {
                if let Some(Value::Object(res)) = rm.get_mut("result") {
                    res.insert("caExists".into(), json!(exists));
                    res.insert("caPem".into(), json!(ca));
                    res.insert("unrestricted".into(), json!(true));
                }
            }
        }
        return Ok(r);
    }
    if name == "capture.entries" {
        let path = har_file(dir, &args);
        if Path::new(&path).is_file() {
            let limit = arg_int(&args, "limit", 0);
            return Ok(ok(har_full(&path, limit)));
        }
        return Ok(net("capture.entries", &json!({}), &ctx));
    }
    if name == "capture.export" {
        let default_out = "capture-copy.har".to_string();
        let out_s = args
            .get("out")
            .and_then(|v| if util::truthy(v) { Some(util::vstr(v)) } else { None })
            .unwrap_or(default_out);
        let out_path = resolve_path(dir, &out_s);
        let src = session_har(dir);
        if Path::new(&src).is_file() {
            if let Some(parent) = Path::new(&out_path).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            fs::copy(&src, &out_path)?;
            let bytes = fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
            let total = har_full(&out_path, 0)
                .get("total")
                .cloned()
                .unwrap_or(json!(0));
            return Ok(ok(json!({"path": out_path, "bytes": bytes, "entries": total})));
        }
        return Ok(net("capture.export", &json!({"out": out_path}), &ctx));
    }
    if name == "capture.clear" {
        return Ok(net("capture.clear", &json!({}), &ctx));
    }
    if name == "capture.mitm" {
        let out_v = args.get("out").cloned().unwrap_or(Value::Null);
        let mut r = net("capture.mitm", &json!({"out": out_v}), &ctx);
        if util::err_is_ok(&r) {
            let ca = session_ca(dir);
            if let Value::Object(ref mut rm) = r {
                if let Some(Value::Object(res)) = rm.get_mut("result") {
                    res.insert("caPem".into(), json!(ca));
                }
            }
        }
        return Ok(r);
    }
    if name == "capture.har" || name == "har.summary" {
        let path = har_file(dir, &args);
        let limit = arg_int(&args, "limit", 0);
        return Ok(ok(har_summary(&path, limit)));
    }
    if name == "har.entries" {
        let path = har_file(dir, &args);
        let limit = arg_int(&args, "limit", 0);
        return Ok(ok(har_full(&path, limit)));
    }

    // ---------------- Shell ---------------- //
    if name == "shell.exec" {
        let mut a = match &args {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        if a.get("cwd").map(util::truthy).unwrap_or(false) {
            let cwd = a.get("cwd").map(util::vstr).unwrap_or_default();
            let p = resolve_path(dir, &cwd);
            a.insert("cwd".into(), json!(p));
        }
        return Ok(net("shell.exec", &Value::Object(a), &ctx));
    }

    // ---------------- 文件系统 ---------------- //
    if name.starts_with("files.") {
        return files_call(name, &args, dir);
    }

    // ---------------- 调度 / 元 ---------------- //
    if name == "schedule.add" {
        let package = req_str(&args, "package")?;
        let typ = arg_raw_or(&args, "type", "daily");
        let at = match args.get("at") {
            Some(Value::String(s)) => Some(s.clone()),
            _ => None,
        };
        let every = match args.get("every") {
            Some(Value::Null) | None => None,
            Some(v) => to_i64(v),
        };
        let config = match args.get("config") {
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            Some(v) if util::truthy(v) && !v.is_string() => Some(util::vstr(v)),
            _ => None,
        };
        let r = scheduler::add(&package, &typ, at.as_deref(), every, config.as_deref());
        if r.get("ok").and_then(|v| v.as_bool()) == Some(false) {
            return Ok(r);
        }
        let id = r.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let item = if id.is_empty() {
            r
        } else {
            patch_schedule_item(&id, &args).unwrap_or(r)
        };
        return Ok(ok(item));
    }
    if name == "schedule.list" {
        return Ok(ok(Value::Array(scheduler::list_schedules())));
    }
    if name == "schedule.remove" {
        let id = req_str(&args, "id")?;
        return Ok(ok(json!({"removed": scheduler::remove(&id)})));
    }
    if name == "schedule.enable" {
        let id = req_str(&args, "id")?;
        let on = match args.get("on") {
            None => true,
            Some(v) => util::truthy(v),
        };
        return Ok(ok(json!({"updated": scheduler::enable(&id, on)})));
    }
    if name == "debug.status" {
        return Ok(ok(json!({
            "runtimeVersion": RUNTIME_VERSION,
            "openMode": openmode::unrestricted(),
            "unrestricted": true,
            "tools": aitools_spec::TOOL_COUNT,
            "runsAlive": registry::list_runs(30, true).len(),
            "session": session_dict(sid),
        })));
    }
    if name == "session.info" {
        return Ok(ok(session_dict(sid)));
    }
    if name == "tools.list" {
        let fmt = arg_raw_or(&args, "format", "mcp");
        let res = if fmt == "mcp" {
            aitools_spec::to_mcp()
        } else {
            json!({"tools": aitools_spec::to_openai()})
        };
        return Ok(ok(res));
    }

    Ok(err("E_UNKNOWN_TOOL", &format!("未实现: {name}")))
}

fn split_url_authority(url: &str) -> (String, String) {
    if let Some(i) = url.find("://") {
        let scheme = url[..i].to_string();
        let rest = &url[i + 3..];
        let end = rest
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(rest.len());
        (scheme, rest[..end].to_string())
    } else {
        (String::new(), String::new())
    }
}

/// 一次请求里顺序执行多个工具调用（对应 Python `call_many`）。
pub(crate) fn call_many(calls: &Value, session_id: &str) -> Value {
    let arr: Vec<Value> = calls.as_array().cloned().unwrap_or_default();
    let mut out: Vec<Value> = Vec::new();
    for c in arr {
        let name_val = if c.is_object() {
            c.get("name").cloned().unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        let name_str = match &name_val {
            Value::String(s) => s.clone(),
            other => util::vstr(other),
        };
        let a = if c.is_object() {
            match c.get("arguments") {
                Some(v) if util::truthy(v) => v.clone(),
                _ => json!({}),
            }
        } else {
            json!({})
        };
        let r = call(&name_str, &a, session_id);
        let mut m = Map::new();
        m.insert("name".into(), name_val);
        if let Value::Object(rm) = r {
            for (k, v) in rm {
                m.insert(k, v);
            }
        }
        out.push(Value::Object(m));
    }
    Value::Array(out)
}

// --------------------------------------------------------------------------- //
// 测试
// --------------------------------------------------------------------------- //

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct EnvGuard {
        old: Option<std::ffi::OsString>,
    }
    impl EnvGuard {
        fn set(dir: &Path) -> Self {
            let old = std::env::var_os("SELTRANBOX_HOME");
            unsafe {
                std::env::set_var("SELTRANBOX_HOME", dir);
            }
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
            "sb-aitools-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            n
        ));
        let _ = fs::create_dir_all(&d);
        d
    }

    #[test]
    fn tools_list_and_unknown_tool() {
        let _g = crate::registry::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tmp_dir("tools");
        let _env = EnvGuard::set(&dir);

        let r = call("tools.list", &json!({}), "t1");
        assert_eq!(r["ok"], true);
        let tools = r["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 55);
        assert!(tools.iter().any(|t| t["name"] == "script.exec"));
        assert!(tools[0].get("inputSchema").is_some());

        let r_openai = call("tools.list", &json!({"format": "openai"}), "t1");
        assert_eq!(r_openai["ok"], true);
        let ot = r_openai["result"]["tools"].as_array().unwrap();
        assert_eq!(ot.len(), 55);
        assert_eq!(ot[0]["type"], "function");

        let unk = call("nope.tool", &json!({}), "t1");
        assert_eq!(unk["ok"], false);
        assert_eq!(unk["error"]["code"], "E_UNKNOWN_TOOL");
        assert!(unk["error"]["message"].as_str().unwrap().contains("nope.tool"));

        // 永不 panic
        let bad = call("files.read", &json!("not-an-object"), "t1");
        assert_eq!(bad["ok"], false);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn schedule_add_list_enable_remove() {
        let _g = crate::registry::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tmp_dir("sched");
        let _env = EnvGuard::set(&dir);

        let list0 = call("schedule.list", &json!({}), "s1");
        assert_eq!(list0["ok"], true);
        assert_eq!(list0["result"].as_array().unwrap().len(), 0);

        let bad = call(
            "schedule.add",
            &json!({"package": "/tmp/x.sbox", "type": "weekly"}),
            "s1",
        );
        assert_eq!(bad["ok"], false);

        let added = call(
            "schedule.add",
            &json!({"package": "/tmp/x.sbox", "type": "interval", "every": 3600,
                    "key": "k", "pubkey": "p"}),
            "s1",
        );
        assert_eq!(added["ok"], true);
        let item = &added["result"];
        assert_eq!(item["type"], "interval");
        assert_eq!(item["every"], 3600);
        assert_eq!(item["key"], "k");
        assert_eq!(item["pubkey"], "p");
        assert_eq!(item["allowNet"], true);
        assert_eq!(item["allowShell"], true);
        let id = item["id"].as_str().unwrap().to_string();

        let listed = call("schedule.list", &json!({}), "s1");
        assert_eq!(listed["result"].as_array().unwrap().len(), 1);

        let dis = call("schedule.enable", &json!({"id": id, "on": false}), "s1");
        assert_eq!(dis["ok"], true);
        assert_eq!(dis["result"]["updated"], true);
        let item2 = &call("schedule.list", &json!({}), "s1")["result"][0];
        assert_eq!(item2["enabled"], false);

        let rm = call("schedule.remove", &json!({"id": id}), "s1");
        assert_eq!(rm["result"]["removed"], true);
        let rm2 = call("schedule.remove", &json!({"id": id}), "s1");
        assert_eq!(rm2["result"]["removed"], false);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_info_and_files_roundtrip() {
        let _g = crate::registry::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tmp_dir("files");
        let _env = EnvGuard::set(&dir);

        let info = call("session.info", &json!({}), "sess-a");
        assert_eq!(info["ok"], true);
        let r = &info["result"];
        assert_eq!(r["sessionId"], "sess-a");
        assert_eq!(r["openMode"], true);
        assert_eq!(r["capabilities"].as_array().unwrap().len(), 24);
        assert!(r["har"].as_str().unwrap().ends_with("capture.har"));
        assert!(r["ca"].as_str().unwrap().ends_with("ca.pem"));
        assert!(r["workDir"].as_str().unwrap().contains("ai-sessions"));

        // 默认会话
        let d = call("session.info", &json!({}), "");
        assert_eq!(d["result"]["sessionId"], "default");

        let w = call(
            "files.write",
            &json!({"path": "sub/hello.txt", "content": "你好"}),
            "sess-a",
        );
        assert_eq!(w["ok"], true);
        assert_eq!(w["result"]["written"], true);
        assert_eq!(w["result"]["bytes"], 6);

        let r = call("files.read", &json!({"path": "sub/hello.txt"}), "sess-a");
        assert_eq!(r["ok"], true);
        assert_eq!(r["result"]["text"], "你好");

        let ap = call(
            "files.write",
            &json!({"path": "sub/hello.txt", "content": "!", "append": true}),
            "sess-a",
        );
        assert_eq!(ap["result"]["bytes"], 1);
        let r2 = call("files.read", &json!({"path": "sub/hello.txt"}), "sess-a");
        assert_eq!(r2["result"]["text"], "你好!");

        let ls = call("files.list", &json!({"path": "."}), "sess-a");
        assert_eq!(ls["ok"], true);
        // root path "." resolves to out/；不存在 "out/."? resolve(dir,".") => dir/out/. 存在
        assert_eq!(ls["result"]["count"].as_i64().unwrap() >= 1, true);

        let inf = call("files.info", &json!({"path": "sub/hello.txt"}), "sess-a");
        assert_eq!(inf["result"]["exists"], true);
        assert_eq!(inf["result"]["dir"], false);

        let missing = call("files.read", &json!({"path": "nope.txt"}), "sess-a");
        assert_eq!(missing["ok"], false);
        assert_eq!(missing["error"]["code"], "E_NOT_FOUND");

        let _ = fs::remove_dir_all(&dir);
    }
}
