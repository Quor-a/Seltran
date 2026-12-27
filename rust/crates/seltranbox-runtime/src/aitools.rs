//! SeltranBox AI 工具层（MCP / OpenAI function calling）——对 `seltranbox/runtime/aitools/*` 的移植。

use crate::util;
use crate::util::RtResult;
use serde_json::{json, Value};

/// `script.exec`：给一段 JS（可带 files/config/manifest）→ 打包 → 运行 → 返回结果。
pub fn script_exec(args: &Value) -> RtResult<Value> {
    let code = args.get("code").and_then(|v| v.as_str()).unwrap_or("");
    let mut entries = serde_json::Map::new();
    let mut manifest = crate::seltranbox::template_manifest();
    manifest["name"] = json!("AI script");
    manifest["limits"] = crate::seltranbox::host_limits();
    if let Some(Value::Object(m)) = args.get("manifest") {
        for (k, v) in m {
            manifest[k] = v.clone();
        }
    }
    let mut main_code = code.to_string();
    if let Some(Value::Object(files)) = args.get("files") {
        for (rel, content) in files {
            let rel = rel.replace('\\', "/").trim_start_matches('/').to_string();
            if rel.starts_with("..") || rel.is_empty() {
                continue;
            }
            if rel == "main.js" {
                if let Some(s) = content.as_str() {
                    main_code = s.to_string();
                }
                continue;
            }
            if rel == "manifest.json" {
                if let Some(s) = content.as_str() {
                    if let Ok(Value::Object(extra)) = serde_json::from_str::<Value>(s) {
                        for (k, v) in extra {
                            manifest[k] = v;
                        }
                    }
                }
                continue;
            }
            let text = match content {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            entries.insert(rel, json!(text));
        }
    }
    if (main_code.trim()).is_empty() {
        return Ok(json!({"ok": false, "error": {"code": "E_BAD_ARGS", "message": "code 不能为空（或 files 里提供 main.js）"}}));
    }
    let config = args.get("config").cloned().unwrap_or(json!({}));
    entries.insert("manifest.json".into(), json!(manifest.to_string()));
    entries.insert("main.js".into(), json!(main_code));
    entries.insert("config/default.json".into(), json!(config.to_string()));

    let session_dir = crate::seltranbox::work_dir()
        .join("ai-sessions")
        .join(format!("script-{}", hex::encode(rand_bytes(4))));
    let pkg_dir = session_dir.join("src");
    let _ = std::fs::create_dir_all(pkg_dir.join("config"));
    let _ = util::write_json(pkg_dir.join("manifest.json"), &manifest);
    let _ = util::write_json(pkg_dir.join("config/default.json"), &config);
    let _ = std::fs::write(pkg_dir.join("main.js"), &main_code);
    for (rel, v) in &entries {
        if rel == "manifest.json" || rel == "main.js" || rel == "config/default.json" {
            continue;
        }
        if let Some(s) = v.as_str() {
            let p = pkg_dir.join(rel);
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(p, s);
        }
    }
    let pkg = session_dir.join("pkg.sbox").to_string_lossy().to_string();
    crate::packer::build_package(&pkg_dir.to_string_lossy(), &pkg, None, None)?;
    if args.get("dryRun").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Ok(json!({
            "ok": true, "package": pkg, "state": "DRY_RUN",
            "apis": ["console/$sb", "net.*", "crawler.*", "capture.*", "shell.exec",
                     "files.*", "storage.*", "ui.*", "input.*", "screen.*", "app.*",
                     "device.*", "threads.*", "events.*", "floaty.*", "engines.*",
                     "require(任意模块)"],
            "manifest": manifest
        }));
    }
    let timeout = args.get("timeoutMs").and_then(|v| v.as_i64()).filter(|n| *n > 0);
    let host = crate::seltranbox::SeltranBoxHost::new()?;
    let res = host.run(&pkg, None, None, None, false, timeout, true)?;
    let run_id = res.get("runId").and_then(|v| v.as_str()).unwrap_or("");
    let out = collect_out(run_id);
    let mut obj = res;
    if let Value::Object(ref mut m) = obj {
        m.insert("ok".into(), json!(true));
        m.insert("package".into(), json!(pkg));
        m.insert("out".into(), out);
        m.insert(
            "manifest".into(),
            json!({"capabilities": manifest["capabilities"], "network": manifest["network"]}),
        );
    }
    Ok(obj)
}

fn rand_bytes(n: usize) -> Vec<u8> {
    use rand_core::{OsRng, RngCore};
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    v
}

fn collect_out(run_id: &str) -> Value {
    let dir = crate::seltranbox::runs_dir().join(run_id).join("out");
    let mut files = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if e.path().is_file() {
                let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                files.push(json!({"name": e.file_name().to_string_lossy(), "bytes": size}));
            }
        }
    }
    json!({"dir": dir.to_string_lossy(), "files": files})
}

/// `ai` 子命令分发（MCP tools / schemas / call / serve / serve-http / info）。
pub fn cli_ai(args: &[String]) -> Result<i32, String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = args.get(1..).unwrap_or(&[]);
    match sub {
        "test" => {
            println!("{}", "ai test: 见 `cargo test -p seltranbox-runtime`");
            Ok(0)
        }
        "tools" => {
            println!("{}", crate::aitools_spec::to_json("mcp"));
            Ok(0)
        }
        "schemas" => {
            println!("{}", crate::aitools_spec::to_json("openai"));
            Ok(0)
        }
        "info" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "runtime": crate::seltranbox::RUNTIME_VERSION,
                    "unrestricted": true,
                    "tools": crate::aitools_spec::tool_names().len(),
                }))
                .unwrap_or_default()
            );
            Ok(0)
        }
        "call" => {
            let name = rest.first().cloned().ok_or("ai call 需要 NAME")?;
            let mut a = json!({});
            if let Some(pos) = rest.iter().position(|x| x == "--args") {
                if let Some(s) = rest.get(pos + 1) {
                    a = serde_json::from_str(s).map_err(|e| format!("--args 不是合法 JSON: {}", e))?;
                }
            }
            let r = crate::aitools_dispatch::call(&name, &a, "");
            println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
            Ok(0)
        }
        "serve-http" => {
            let bind = rest
                .windows(2)
                .find(|w| w[0] == "--bind")
                .map(|w| w[1].clone())
                .unwrap_or_else(|| "127.0.0.1:8765".into());
            crate::aitools_server::serve_http(&bind);
            Ok(0)
        }
        "serve" => {
            crate::aitools_server::serve_stdio();
            Ok(0)
        }
        other => Err(format!("未知 ai 子命令: {}", other)),
    }
}
