//! SeltranBox API 门面 —— `seltranbox/runtime/apis.py` 的 Rust 逐函数移植。
//!
//! 虚拟设备类 API 走 `state.json`；网络 / 爬虫 / 抓包 / Shell 类 API 委托给
//! `crate::netcli::dispatch`；审计日志写 `runDir/logs/run.log`。

use crate::util::{self, RtError};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// 走宿主侧真实实现的 API（与 Python `apis.NET_OPS` 完全一致）。
pub const NET_OPS: [&str; 22] = [
    "net.http",
    "net.robots",
    "net.check",
    "net.ws",
    "crawler.fetch",
    "crawler.select",
    "crawler.extract",
    "crawler.links",
    "crawler.table",
    "crawler.text",
    "crawler.regex",
    "crawler.crawl",
    "crawler.export",
    "capture.status",
    "capture.entries",
    "capture.export",
    "capture.clear",
    "capture.har",
    "capture.start",
    "capture.stop",
    "capture.mitm",
    "shell.exec",
];

/// 与 Python `apis.INITIAL_STATE` 同形（每次返回新对象）。
pub fn initial_state() -> Value {
    json!({
        "currentPackage": "",
        "nodes": [
            {
                "id": "com.demo:id/title", "text": "首页", "desc": "页面标题",
                "cls": "android.widget.TextView", "bounds": [0, 60, 1080, 140], "clickable": false
            },
            {
                "id": "com.demo:id/search", "text": "搜索", "desc": "搜索输入框",
                "cls": "android.widget.EditText", "bounds": [100, 180, 980, 260], "clickable": true
            },
            {
                "id": "com.demo:id/signin", "text": "每日签到", "desc": "签到按钮",
                "cls": "android.widget.Button", "bounds": [380, 900, 700, 980], "clickable": true
            }
        ],
        "kv": {}, "actions": [], "apiCalls": 0, "writtenBytes": 0,
        "screen": {"width": 1080, "height": 1920, "rotation": 0}
    })
}

fn err(code: &str, msg: impl Into<String>) -> Value {
    RtError::new(code, msg).to_value()
}

fn ok(result: Value) -> Value {
    json!({"ok": true, "result": result, "elapsedMs": 0})
}

fn log_record(run_dir: &str, level: &str, event: &str, fields: Vec<(&str, Value)>) {
    let mut rec = Map::new();
    rec.insert("ts".to_string(), Value::String(util::now_iso_ms()));
    rec.insert("level".to_string(), Value::String(level.to_string()));
    rec.insert("event".to_string(), Value::String(event.to_string()));
    for (k, v) in fields {
        rec.insert(k.to_string(), v);
    }
    if let Ok(line) = serde_json::to_string(&Value::Object(rec)) {
        let p = Path::new(run_dir).join("logs").join("run.log");
        let _ = util::append_line(p, &line);
    }
}

fn is_abs_path(s: &str) -> bool {
    if Path::new(s).is_absolute() {
        return true;
    }
    #[cfg(windows)]
    {
        if s.starts_with('/') || s.starts_with('\\') {
            return true;
        }
        let b = s.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return true;
        }
    }
    false
}

fn join_path(root: &str, rel: &str) -> String {
    if is_abs_path(rel) {
        rel.to_string()
    } else if root.is_empty() {
        rel.to_string()
    } else {
        Path::new(root).join(rel).to_string_lossy().into_owned()
    }
}

fn abs_path_str(p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

/// Python `str(a.get(key, default))`：key 缺失 → default；存在 null → "None"。
fn arg_str_default(a: &Map<String, Value>, key: &str, default: &str) -> String {
    match a.get(key) {
        None => default.to_string(),
        Some(Value::Null) => "None".to_string(),
        Some(v) => util::vstr(v),
    }
}

/// Python `str(a.get(key))`：缺失或 null 都 → "None"。
fn arg_str_get(a: &Map<String, Value>, key: &str) -> String {
    match a.get(key) {
        None | Some(Value::Null) => "None".to_string(),
        Some(v) => util::vstr(v),
    }
}

/// Python `str(a.get(k1) or a.get(k2) or "")`。
fn arg_or_truthy_str(a: &Map<String, Value>, k1: &str, k2: &str) -> String {
    if let Some(v) = a.get(k1) {
        if util::truthy(v) {
            return util::vstr(v);
        }
    }
    if let Some(v) = a.get(k2) {
        if util::truthy(v) {
            return util::vstr(v);
        }
    }
    String::new()
}

/// Python `str(a.get(key) or "")`。
fn arg_or_empty_str(a: &Map<String, Value>, key: &str) -> String {
    match a.get(key) {
        Some(v) if util::truthy(v) => util::vstr(v),
        _ => String::new(),
    }
}

fn default_if_falsy(v: Option<&Value>, default: Value) -> Value {
    match v {
        Some(val) if util::truthy(val) => val.clone(),
        _ => default,
    }
}

fn match_node(node: &Value, sel: &Value) -> bool {
    let Some(sel_map) = sel.as_object() else {
        return false;
    };
    let text = util::sget(node, "text");
    let desc = util::sget(node, "desc");
    let nid = util::sget(node, "id");
    let cls = util::sget(node, "cls");
    for (k, v) in sel_map {
        let sv = util::vstr(v);
        match k.as_str() {
            "textContains" => {
                if !text.contains(&sv) {
                    return false;
                }
            }
            "text" => {
                if sv != text {
                    return false;
                }
            }
            "descContains" => {
                if !desc.contains(&sv) {
                    return false;
                }
            }
            "idContains" => {
                if !nid.contains(&sv) {
                    return false;
                }
            }
            "className" => {
                if sv != cls {
                    return false;
                }
            }
            "clickable" => {
                let node_clickable = node.get("clickable").map(util::truthy).unwrap_or(false);
                if util::truthy(v) != node_clickable {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn state_actions_push(state: &mut Value, item: Value) {
    if !state.is_object() {
        *state = json!({});
    }
    if let Some(obj) = state.as_object_mut() {
        let entry = obj.entry("actions".to_string()).or_insert_with(|| json!([]));
        if !entry.is_array() {
            *entry = json!([]);
        }
        if let Some(arr) = entry.as_array_mut() {
            arr.push(item);
        }
    }
}

fn state_set_str(state: &mut Value, key: &str, value: String) {
    if !state.is_object() {
        *state = json!({});
    }
    if let Some(obj) = state.as_object_mut() {
        obj.insert(key.to_string(), Value::String(value));
    }
}

fn list_dir_sorted(d: &Path) -> Vec<String> {
    let mut names: Vec<String> = match fs::read_dir(d) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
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

fn context_get_or(context: &Value, key: &str, default: Value) -> Value {
    match context.get(key) {
        Some(v) if util::truthy(v) => v.clone(),
        _ => default,
    }
}

fn dispatch_impl(
    api: &str,
    args: &Value,
    ctx: &Value,
    state: &mut Value,
    context: &Value,
    run_dir: &str,
) -> Result<Value, RtError> {
    let root = util::sget(ctx, "root");
    let empty = Map::new();
    let a: &Map<String, Value> = args.as_object().unwrap_or(&empty);
    let a_val = Value::Object(a.clone());

    // ---- 网络 / 爬虫 / 抓包 / Shell：委托 netcli ----
    if NET_OPS.contains(&api) {
        let full_ctx = json!({
            "runId": context_get_or(context, "runId", json!("")),
            "runDir": run_dir,
            "root": root,
            "manifest": context_get_or(context, "manifest", json!({})),
            "granted": context_get_or(context, "granted", json!([])),
            "limits": context_get_or(context, "limits", json!({})),
            "config": context_get_or(context, "config", json!({})),
        });
        let r = crate::netcli::dispatch(api, &a_val, &full_ctx);
        if util::truthy(r.get("ok").unwrap_or(&Value::Null)) {
            log_record(
                run_dir,
                "INFO",
                "api",
                vec![
                    ("api", json!(api)),
                    ("net", json!(true)),
                    ("args", a_val.clone()),
                    ("ok", json!(true)),
                ],
            );
            return Ok(ok(r.get("result").cloned().unwrap_or(Value::Null)));
        }
        let e = r.get("error").cloned().unwrap_or_else(|| json!({}));
        let code = e
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("E_INTERNAL")
            .to_string();
        let msg = e
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("网络操作失败")
            .to_string();
        return Ok(err(&code, msg));
    }

    if api == "log.emit" {
        let level = match a.get("level") {
            None => "INFO".to_string(),
            Some(v) => util::vstr(v),
        };
        let msg = arg_str_default(a, "msg", "");
        log_record(run_dir, &level, "script.log", vec![("msg", json!(msg))]);
        return Ok(json!({"ok": true, "result": null, "elapsedMs": 0}));
    }

    // ---- UI ----
    if api.starts_with("ui.") {
        let sel = default_if_falsy(a.get("selector"), json!({}));
        if api == "ui.findOne" || api == "ui.exists" {
            let found = state
                .get("nodes")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.iter().find(|n| match_node(n, &sel)))
                .cloned()
                .unwrap_or(Value::Null);
            return Ok(ok(found));
        }
        if api == "ui.findAll" {
            let found: Vec<Value> = state
                .get("nodes")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter(|n| match_node(n, &sel)).cloned().collect())
                .unwrap_or_default();
            return Ok(ok(Value::Array(found)));
        }
        let node = default_if_falsy(a.get("node"), json!({}));
        if !util::truthy(&node) {
            return Ok(err("E_BAD_ARGS", "缺少 node，请先 findOne"));
        }
        let node_id = node.get("id").cloned().unwrap_or(Value::Null);
        let text = arg_str_default(a, "text", "");
        state_actions_push(
            state,
            json!({"api": api, "node": node_id, "text": text}),
        );
        return Ok(ok(json!(true)));
    }

    // ---- 输入 ----
    if api.starts_with("input.") {
        state_actions_push(state, json!({"api": api, "args": a_val}));
        return Ok(ok(json!(true)));
    }

    // ---- 屏幕 / 应用 / 设备 ----
    match api {
        "screen.capture" => {
            return Ok(ok(json!({
                "width": 1080, "height": 1920, "handle": "virtual-frame-0"
            })));
        }
        "screen.findColor" | "screen.findImage" => {
            return Ok(ok(json!({
                "found": true, "x": 540, "y": 940, "confidence": 0.93
            })));
        }
        "app.launch" => {
            let pkg = arg_or_truthy_str(a, "package", "name");
            state_set_str(state, "currentPackage", pkg.clone());
            state_actions_push(state, json!({"api": api, "name": pkg}));
            return Ok(ok(json!(true)));
        }
        "app.currentPackage" => {
            let v = state.get("currentPackage").cloned().unwrap_or(Value::Null);
            return Ok(ok(v));
        }
        "app.openUrl" => {
            let url = arg_or_empty_str(a, "url");
            state_actions_push(state, json!({"api": api, "url": url.clone()}));
            return Ok(ok(json!({"opened": true, "url": url})));
        }
        "device.info" => {
            let screen = state.get("screen").cloned().unwrap_or(Value::Null);
            return Ok(ok(json!({
                "model": "SeltranBox", "sdk": 34, "screen": screen,
                "runtime": "rust-seltranbox", "unrestricted": true
            })));
        }
        _ => {}
    }

    // ---- 文件 ----
    if api.starts_with("files.") {
        let rel = arg_str_default(a, "path", "");
        let target = join_path(&root, &rel);
        let tpath = Path::new(&target);
        match api {
            "files.join" => return Ok(ok(json!(target))),
            "files.exists" => return Ok(ok(json!(tpath.is_file()))),
            "files.list" => {
                let d: PathBuf = if tpath.is_dir() {
                    tpath.to_path_buf()
                } else {
                    match tpath.parent() {
                        Some(par) => par.to_path_buf(),
                        None => PathBuf::new(),
                    }
                };
                return Ok(ok(json!(list_dir_sorted(&d))));
            }
            "files.read" => {
                if !tpath.is_file() {
                    return Ok(err("E_FILE_NOT_FOUND", format!("文件不存在: {target}")));
                }
                let bytes = fs::read(tpath).map_err(|e| RtError::internal(e.to_string()))?;
                let text = String::from_utf8_lossy(&bytes).into_owned();
                return Ok(ok(json!(text)));
            }
            "files.write" => {
                let data = arg_str_default(a, "data", "");
                let abs = abs_path_str(&target);
                if let Some(parent) = abs.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)
                            .map_err(|e| RtError::internal(e.to_string()))?;
                    }
                }
                fs::write(&abs, data.as_bytes()).map_err(|e| RtError::internal(e.to_string()))?;
                return Ok(ok(json!(true)));
            }
            "files.readBinary" => {
                let bytes = fs::read(tpath).map_err(|e| RtError::internal(e.to_string()))?;
                let enc = base64::engine::general_purpose::STANDARD.encode(&bytes);
                return Ok(ok(json!(enc)));
            }
            "files.writeBinary" => {
                let b64 = arg_str_default(a, "base64", "");
                let bytes = b64decode_lenient(&b64).map_err(RtError::internal)?;
                let abs = abs_path_str(&target);
                if let Some(parent) = abs.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)
                            .map_err(|e| RtError::internal(e.to_string()))?;
                    }
                }
                fs::write(&abs, &bytes).map_err(|e| RtError::internal(e.to_string()))?;
                return Ok(ok(json!(true)));
            }
            _ => {}
        }
    }

    // ---- 键值存储 ----
    if api.starts_with("storage.") {
        if matches!(
            api,
            "storage.get" | "storage.set" | "storage.remove" | "storage.keys"
        ) {
            if !state.is_object() {
                *state = json!({});
            }
            if let Some(obj) = state.as_object_mut() {
                let kv_val = obj.entry("kv".to_string()).or_insert_with(|| json!({}));
                if !kv_val.is_object() {
                    *kv_val = json!({});
                }
                if let Some(kv) = kv_val.as_object_mut() {
                    match api {
                        "storage.get" => {
                            let key = arg_str_get(a, "key");
                            let v = kv.get(&key).cloned().unwrap_or(Value::Null);
                            return Ok(ok(v));
                        }
                        "storage.set" => {
                            let key = arg_str_get(a, "key");
                            let val = a.get("value").cloned().unwrap_or(Value::Null);
                            kv.insert(key, val);
                            return Ok(ok(json!(true)));
                        }
                        "storage.remove" => {
                            let key = arg_str_get(a, "key");
                            kv.remove(&key);
                            return Ok(ok(json!(true)));
                        }
                        "storage.keys" => {
                            let keys: Vec<Value> = kv
                                .keys()
                                .map(|k| Value::String(k.clone()))
                                .collect();
                            return Ok(ok(Value::Array(keys)));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // ---- 其余占位动作 API ----
    if matches!(
        api,
        "device.control"
            | "events.on"
            | "threads.start"
            | "floaty.show"
            | "floaty.close"
            | "engines.execScript"
            | "lifecycle.stop"
    ) {
        state_actions_push(state, json!({"api": api, "args": a_val}));
        return Ok(ok(json!(true)));
    }

    Ok(err("E_UNKNOWN_API", format!("未知 API: {api}")))
}

/// 与 Python `apis.dispatch` 逐语义一致；返回
/// `{"ok":true,"result":...,"elapsedMs":...}` 或 `{"ok":false,"error":{"code","message"}}`。
pub fn dispatch(
    api: &str,
    args: &Value,
    ctx: &Value,
    state: &mut Value,
    context: &Value,
    run_dir: &str,
) -> Value {
    match dispatch_impl(api, args, ctx, state, context, run_dir) {
        Ok(v) => v,
        Err(e) => e.to_value(),
    }
}

fn to_compact(v: &Value) -> String {
    serde_json::to_string(v)
        .unwrap_or_else(|_| String::from("{\"ok\":false,\"error\":{\"code\":\"E_INTERNAL\"}}"))
}

/// 读取/持久化 `runDir/state.json` 与 `context.json`，落 `run.log`，返回 JSON 字符串。
pub fn handle(raw: &str) -> String {
    let t0 = Instant::now();
    let req = match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(m)) => Value::Object(m),
        Ok(_) => return to_compact(&err("E_BAD_REQUEST", "请求不是合法 JSON")),
        Err(_) => return to_compact(&err("E_BAD_REQUEST", "请求不是合法 JSON")),
    };
    let empty_ctx = json!({});
    let ctx = default_if_falsy(req.get("ctx"), empty_ctx);
    let run_dir = match ctx.get("runDir").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() && Path::new(s).is_dir() => s.to_string(),
        _ => return to_compact(&err("E_BAD_REQUEST", "缺少有效 runDir")),
    };

    let outcome: Result<Value, RtError> = (|| {
        let context = util::read_json_or(Path::new(&run_dir).join("context.json"), json!({}));
        let mut state =
            util::read_json_or(Path::new(&run_dir).join("state.json"), initial_state());
        let api = match req.get("api") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => String::new(),
            Some(v) => util::vstr(v),
        };
        let args = match req.get("args") {
            Some(v) if util::truthy(v) => v.clone(),
            _ => json!({}),
        };
        let resp = dispatch_impl(&api, &args, &ctx, &mut state, &context, &run_dir)?;
        util::write_json(Path::new(&run_dir).join("state.json"), &state)?;
        if util::err_is_ok(&resp) {
            let ms = resp.get("elapsedMs").cloned().unwrap_or(Value::Null);
            log_record(
                &run_dir,
                "INFO",
                "api",
                vec![
                    ("api", json!(api)),
                    ("args", args.clone()),
                    ("ok", json!(true)),
                    ("ms", ms),
                ],
            );
        } else {
            let code = resp
                .get("error")
                .and_then(|e| e.get("code"))
                .cloned()
                .unwrap_or(Value::Null);
            let message = resp
                .get("error")
                .and_then(|e| e.get("message"))
                .cloned()
                .unwrap_or(Value::Null);
            log_record(
                &run_dir,
                "WARN",
                "api.rejected",
                vec![
                    ("api", json!(api)),
                    ("code", code),
                    ("args", args.clone()),
                    ("message", message),
                ],
            );
        }
        Ok(resp)
    })();

    let mut resp = match outcome {
        Ok(v) => v,
        Err(e) => {
            let api_val = req.get("api").cloned().unwrap_or(Value::Null);
            let msg = e.message.clone();
            log_record(
                &run_dir,
                "ERROR",
                "api.exception",
                vec![("api", api_val), ("error", json!(msg))],
            );
            err("E_INTERNAL", msg)
        }
    };

    let need_elapsed = resp.is_object() && resp.get("elapsedMs").is_none();
    if need_elapsed {
        let ms = ((t0.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
        if let Some(obj) = resp.as_object_mut() {
            obj.insert("elapsedMs".to_string(), json!(ms));
        }
    }
    to_compact(&resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "sb-apis-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            n
        ));
        let _ = fs::create_dir_all(&d);
        d
    }

    fn ctx_for(dir: &Path) -> (Value, Value, String) {
        let root = dir.to_string_lossy().into_owned();
        let ctx = json!({"root": root});
        let context = json!({"runId": "test-run"});
        (ctx, context, root)
    }

    #[test]
    fn initial_state_shape() {
        let st = initial_state();
        assert_eq!(st["currentPackage"], "");
        assert_eq!(st["nodes"].as_array().unwrap().len(), 3);
        assert_eq!(st["kv"], json!({}));
        assert_eq!(st["actions"], json!([]));
        assert_eq!(st["screen"]["width"], 1080);
        assert_eq!(st["screen"]["height"], 1920);
    }

    #[test]
    fn files_dispatch_roundtrip() {
        let dir = tmp_dir("files");
        let (ctx, context, root) = ctx_for(&dir);
        let run_dir = dir.to_string_lossy().into_owned();
        let mut state = initial_state();

        let r = dispatch("files.join", &json!({"path": "a/b.txt"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(r["ok"], true);
        let expect = Path::new(&root).join("a/b.txt").to_string_lossy().into_owned();
        assert_eq!(r["result"], json!(expect));

        let w = dispatch("files.write", &json!({"path": "a/b.txt", "data": "你好世界"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(w["ok"], true, "{w}");
        let ex = dispatch("files.exists", &json!({"path": "a/b.txt"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(ex["result"], true);
        let rd = dispatch("files.read", &json!({"path": "a/b.txt"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(rd["result"], "你好世界");
        let ls = dispatch("files.list", &json!({"path": "a/b.txt"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(ls["result"], json!(["b.txt"]));

        let missing = dispatch("files.read", &json!({"path": "nope.txt"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(missing["ok"], false);
        assert_eq!(missing["error"]["code"], "E_FILE_NOT_FOUND");

        // 二进制往返
        let raw = vec![0u8, 1, 2, 255, 128];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
        let wb = dispatch("files.writeBinary", &json!({"path": "a/bin.dat", "base64": b64}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(wb["ok"], true, "{wb}");
        let rb = dispatch("files.readBinary", &json!({"path": "a/bin.dat"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(rb["result"], json!(b64));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_and_ui_dispatch() {
        let dir = tmp_dir("store");
        let (ctx, context, _root) = ctx_for(&dir);
        let run_dir = dir.to_string_lossy().into_owned();
        let mut state = initial_state();

        let s = dispatch("storage.set", &json!({"key": "k1", "value": {"n": 7}}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(s["ok"], true);
        let g = dispatch("storage.get", &json!({"key": "k1"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(g["result"], json!({"n": 7}));
        let keys = dispatch("storage.keys", &json!({}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(keys["result"], json!(["k1"]));
        let rm = dispatch("storage.remove", &json!({"key": "k1"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(rm["ok"], true);
        let g2 = dispatch("storage.get", &json!({"key": "k1"}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(g2["result"], Value::Null);

        // UI
        let one = dispatch("ui.findOne", &json!({"selector": {"textContains": "签到"}}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(one["result"]["id"], "com.demo:id/signin");
        let all = dispatch("ui.findAll", &json!({"selector": {"clickable": true}}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(all["result"].as_array().unwrap().len(), 2);
        let exists = dispatch("ui.exists", &json!({"selector": {"text": "首页"}}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(exists["result"]["id"], "com.demo:id/title");

        let bad = dispatch("ui.click", &json!({}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["error"]["code"], "E_BAD_ARGS");

        let click = dispatch(
            "ui.click",
            &json!({"node": {"id": "com.demo:id/signin"}, "text": "签到"}),
            &ctx,
            &mut state,
            &context,
            &run_dir,
        );
        assert_eq!(click["ok"], true);
        assert_eq!(state["actions"].as_array().unwrap().len(), 1);
        assert_eq!(state["actions"][0]["api"], "ui.click");

        let info = dispatch("device.info", &json!({}), &ctx, &mut state, &context, &run_dir);
        assert_eq!(info["result"]["runtime"], "rust-seltranbox");
        assert_eq!(info["result"]["model"], "SeltranBox");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handle_persists_state_and_logs() {
        let dir = tmp_dir("handle");
        let run_dir = dir.to_string_lossy().into_owned();
        let raw = json!({
            "api": "storage.set", "args": {"key": "x", "value": 42},
            "ctx": {"runDir": run_dir}
        })
        .to_string();
        let reply = handle(&raw);
        let v: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(v["ok"], true, "{reply}");
        assert!(Path::new(&run_dir).join("state.json").is_file());
        let log = fs::read_to_string(Path::new(&run_dir).join("logs").join("run.log")).unwrap_or_default();
        assert!(log.contains("\"api\""), "log missing: {log}");

        let raw2 = json!({
            "api": "storage.get", "args": {"key": "x"}, "ctx": {"runDir": run_dir}
        })
        .to_string();
        let v2: Value = serde_json::from_str(&handle(&raw2)).unwrap();
        assert_eq!(v2["result"], 42);

        let bad: Value = serde_json::from_str(&handle("not-json")).unwrap();
        assert_eq!(bad["error"]["code"], "E_BAD_REQUEST");
        let no_dir: Value =
            serde_json::from_str(&handle(&json!({"api": "device.info", "ctx": {}}).to_string())).unwrap();
        assert_eq!(no_dir["error"]["code"], "E_BAD_REQUEST");
        let unknown: Value = serde_json::from_str(&handle(&json!({
            "api": "no.such", "args": {}, "ctx": {"runDir": run_dir}
        }).to_string())).unwrap();
        assert_eq!(unknown["error"]["code"], "E_UNKNOWN_API");
        assert!(unknown.get("elapsedMs").is_some());
        let _ = fs::remove_dir_all(&dir);
    }
}
