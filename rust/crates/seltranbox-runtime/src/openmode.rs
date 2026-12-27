//! SeltranBox 运行策略 —— 恒定全开放，无任何限制模式（`openmode.py` 的 Rust 移植）。
//!
//! v2.0 起删除了全部「策略闸门」：无受限模式、无域名白名单、无 robots、无限额、无脱敏；
//! 保留的只是工具可用性必需项（审计日志、runId、超时兜底）。本模块所有函数语义与
//! Python 版逐符号对应。

use serde_json::{Value, json};
use std::sync::OnceLock;

pub const SCHEMA: &str = "seltranbox/3";

/// 全部能力，恒定授予（列出来只为 manifest 展示与文档，不构成门禁）。
pub const ALL_CAPS: [&str; 24] = [
    "log", "timer", "storage", "files.read", "files.write",
    "app.launch", "app.info", "ui.read", "ui.action", "input.tap",
    "screen.capture", "screen.vision", "device.info", "device.control",
    "net.http", "crawler", "capture.self", "capture.proxy", "capture.mitm",
    "shell", "events", "threads", "floaty", "engines",
];

/// 2^62 / 2^31 —— 展示用不限量（JSON 数字用 f64 表达，Python `2 ** 62` 是整数；
/// 序列化时 4611686018427387904 在 f64 下精确可表示，输出整数）。
pub fn unlimited() -> Value {
    json!({
        "timeoutMs": 4611686018427387904u64,
        "maxMemoryMb": 2147483648u64,
        "maxThreads": 2147483648u64,
        "maxApiCallsPerMin": 4611686018427387904u64,
        "maxFileWriteBytes": 4611686018427387904u64,
        "maxLogLines": 4611686018427387904u64,
        "maxRequestsPerRun": 4611686018427387904u64,
        "maxBodyBytes": 4611686018427387904u64,
        "maxCrawlPages": 2147483648u64,
        "maxCaptureBytes": 4611686018427387904u64,
        "requestTimeoutMs": 4611686018427387904u64,
        "maxConcurrent": 2147483648u64,
        "minDelayMs": 0,
        "maxRedirects": 2147483648u64
    })
}

/// 默认网络配置（恒定全开放）。
pub fn default_network() -> Value {
    json!({
        "allowHosts": ["*"],
        "respectRobots": false,
        "userAgent": "SeltranBox/2.0 (unrestricted script engine)",
        "followRedirects": true,
        "selfCapture": true,
        "redactHeaders": false,
        "mitm": false
    })
}

/// 恒定 true：引擎永远处于全开放状态。
pub fn unrestricted() -> bool {
    true
}

/// 恒定的默认限额表（每次返回新对象）。
pub fn default_limits() -> Value {
    unlimited()
}

/// 补齐成全开放上下文（供 AI 工具层与 netcli 共用）——逐语义对齐 Python `apply(ctx)`。
pub fn apply(ctx_in: &Value) -> Value {
    let mut ctx = match ctx_in {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    };
    let orig_manifest = match ctx.get("manifest") {
        Some(Value::Object(m)) => m.clone(),
        _ => serde_json::Map::new(),
    };
    let mut m = orig_manifest;
    let mut net = default_network();
    if let (Some(Value::Object(nm)), Value::Object(net_m)) = (m.get("network"), &mut net) {
        for (k, v) in nm {
            net_m.insert(k.clone(), v.clone());
        }
    }
    m.insert("network".into(), net);
    m.entry("schema".to_string()).or_insert_with(|| Value::String(SCHEMA.to_string()));
    ctx.insert("manifest".into(), Value::Object(m));

    let mut limits = unlimited();
    if let Value::Object(lm) = &ctx["limits"] {
        if let Value::Object(lim) = &mut limits {
            for (k, v) in lm {
                lim.insert(k.clone(), v.clone());
            }
        }
    } else if !ctx.contains_key("limits") || ctx["limits"].is_null() {
        // limits 缺失/null 时保留默认表
    }
    ctx.insert("limits".into(), limits);

    let mut granted: Vec<String> = Vec::new();
    if let Some(Value::Array(arr)) = ctx.get("granted") {
        for v in arr {
            if let Value::String(s) = v {
                if !granted.contains(s) {
                    granted.push(s.clone());
                }
            }
        }
    }
    for c in ALL_CAPS {
        if !granted.iter().any(|x| x == c) {
            granted.push(c.to_string());
        }
    }
    ctx.insert("granted".into(), Json_arr(granted));
    ctx.insert("openMode".into(), Value::Bool(true));
    Value::Object(ctx)
}

fn Json_arr(v: Vec<String>) -> Value {
    Value::Array(v.into_iter().map(Value::String).collect())
}

/// 恒定 false：HAR 永不脱敏。
pub fn redact_enabled(_ctx: &Value) -> bool {
    false
}

/// 单例缓存默认网络（避免重复构造；仅内部用）。
pub fn default_network_ref() -> &'static Value {
    static NET: OnceLock<Value> = OnceLock::new();
    NET.get_or_init(default_network)
}
