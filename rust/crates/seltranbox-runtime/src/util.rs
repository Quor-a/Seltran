//! SeltranBox 运行时（PC 侧）公共小工具：错误类型、时间、JSON 文件读写。
//!
//! 全模块用 `serde_json::Value` 互通（与旧 Python 版 dict 一一对应），
//! 行为与 `seltranbox/runtime/*.py` 逐函数对齐；无 GC、无解释器对象堆。

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write as _;
use std::path::Path;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RtError {
    pub code: String,
    pub message: String,
}

impl RtError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.to_string(), message: message.into() }
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("E_INTERNAL", message)
    }
    /// `{"ok":false,"error":{"code","message"}}` —— 与 Python `_err()` 同形。
    pub fn to_value(&self) -> Value {
        serde_json::json!({"ok": false, "error": {"code": self.code, "message": self.message}})
    }
}

impl std::fmt::Display for RtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}
impl std::error::Error for RtError {}

impl From<std::io::Error> for RtError {
    fn from(e: std::io::Error) -> Self {
        RtError::internal(e.to_string())
    }
}
impl From<serde_json::Error> for RtError {
    fn from(e: serde_json::Error) -> Self {
        RtError::new("E_JSON", e.to_string())
    }
}

pub type RtResult<T> = Result<T, RtError>;

/// 本地时间 ISO-8601（带时区，毫秒精度），等价 Python `datetime.now().astimezone().isoformat(timespec="milliseconds")`。
pub fn now_iso_ms() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false)
}

/// 本地时间 ISO-8601（秒精度）。
pub fn now_iso_secs_local() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

/// UTC 时间 ISO-8601（秒精度）。
pub fn now_iso_secs_utc() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn read_text(path: impl AsRef<Path>) -> RtResult<String> {
    Ok(fs::read_to_string(path)?)
}

pub fn read_json_or(path: impl AsRef<Path>, default: Value) -> Value {
    let p = path.as_ref();
    if !p.is_file() {
        return default;
    }
    match fs::read_to_string(p) {
        Ok(s) => serde_json::from_str(&s).unwrap_or(default),
        Err(_) => default,
    }
}

/// 写 JSON（ensure parent dir；UTF-8；indent=2）。
pub fn write_json(path: impl AsRef<Path>, data: &Value) -> RtResult<()> {
    let p = path.as_ref();
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let s = serde_json::to_string_pretty(data).map_err(|e| RtError::internal(e.to_string()))?;
    fs::write(p, s)?;
    Ok(())
}

/// 追加一行（ensure parent dir）。
pub fn append_line(path: impl AsRef<Path>, line: &str) -> RtResult<()> {
    let p = path.as_ref();
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut f = fs::OpenOptions::new().create(true).append(true).open(p)?;
    f.write_all(line.as_bytes())?;
    if !line.ends_with('\n') {
        f.write_all(b"\n")?;
    }
    Ok(())
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn sha256_file(path: impl AsRef<Path>) -> RtResult<String> {
    let data = fs::read(path)?;
    Ok(sha256_hex(&data))
}

/// Python 风格 dict.get(key)（缺失/null → Null）。
pub fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or(&Value::Null)
}

/// JSON 值转字符串（Python `str(x)` 的近似）：字符串去引号，数字/布尔原样，null → "None"/"null"。
pub fn vstr(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// 宽松取字符串（缺失/Null → 空串）。
pub fn sget(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => vstr(other),
    }
}

pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// 深度合并（dict 递归合并，其余覆盖）——对齐 `_deep_merge(a, b)`。
pub fn deep_merge(a: &Value, b: &Value) -> Value {
    match (a, b) {
        (Value::Object(am), Value::Object(bm)) => {
            let mut out: Map<String, Value> = am.clone();
            for (k, v) in bm {
                let merged = match (out.get(k), v) {
                    (Some(Value::Object(_)), Value::Object(_)) => deep_merge(&out[k], v),
                    _ => v.clone(),
                };
                out.insert(k.clone(), merged);
            }
            Value::Object(out)
        }
        _ => b.clone(),
    }
}

/// 非空对象或空对象构造。
pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Object(m)
}

pub fn err_is_ok(resp: &Value) -> bool {
    resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
}

/// `{"ok":true,"result":...,"elapsedMs":...}` —— Python `_ok()`。
pub fn ok_result(result: Value, elapsed_ms: f64) -> Value {
    serde_json::json!({"ok": true, "result": result, "elapsedMs": elapsed_ms})
}

/// 读/解 JSON 对象。
pub fn parse_obj(raw: &str) -> RtResult<Map<String, Value>> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(RtError::new("E_BAD_REQUEST", "请求不是 JSON 对象")),
        Err(_) => Err(RtError::new("E_BAD_REQUEST", "请求不是合法 JSON")),
    }
}
