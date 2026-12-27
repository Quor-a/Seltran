//! SeltranBox 宿主核心（`seltranbox.py` 的 Rust 无 GC 重写）：
//! 脚本包加载、执行实例、生命周期与审计。
//!
//! v2.0 原则不变：manifest 只校验「是 JSON 对象 + 有 main + 入口存在」；
//! 没有能力/限额/域名/签名门禁，全能力恒定注入。
//! 区别：旧版是 Python 宿主 + Node.js 引擎（V8 GC）；本版为 Rust 宿主 +
//! 自研无 GC JS 引擎 `seltran-js`（arena 堆，无 GC/无 Rc 循环），同一进程内执行。

use crate::registry;
use crate::util::{self, RtError, RtResult};
use crate::{apis, netcli, openmode, packer};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

pub const RUNTIME_VERSION: &str = "2.0.0";
pub const CURRENT_SCHEMA: &str = openmode::SCHEMA;

/// 宿主限额仅用于展示。
pub fn host_limits() -> Value {
    openmode::unlimited()
}

pub fn work_dir() -> PathBuf {
    registry::work_dir()
}

pub fn runs_dir() -> PathBuf {
    registry::runs_dir()
}

pub fn template_manifest() -> Value {
    json!({
        "schema": CURRENT_SCHEMA,
        "id": "com.me.mytask",
        "name": "我的脚本",
        "version": "1.0.0",
        "description": "",
        "author": "me",
        "engine": {"lang": "javascript", "minRuntime": "1.0.0", "profile": "es6"},
        "main": "main.js",
        "capabilities": openmode::ALL_CAPS,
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

pub const TEMPLATE_MAIN: &str = r#"// 入口：全部 API 已由宿主无条件注入
const cfg = $sb.config();

console.log('脚本：' + $sb.manifest().name);
console.log('运行 ID：' + $sb.runId());
console.log('全部能力：' + $sb.granted().join(', '));

// 真实 HTTP
const r = net.get('https://example.com/');
console.log('HTTP ' + r.status + ' / ' + r.bytes + ' bytes');

// 真实 HTML 抽取
const titles = crawler.select(r.body, 'h1');
console.log('h1: ' + JSON.stringify(titles));

// 完整 HAR（含请求/响应头与正文）
console.log('抓包条目：' + capture.status().entries);

// 真实 Shell
console.log('shell: ' + shell.exec('echo OK').stdout.trim());

files.write('./out/result.txt', 'done at ' + new Date().toISOString());
console.log('已写出 out/result.txt');
$sb.exit(0);
"#;

pub const TEMPLATE_CONFIG: &str = "{\n  \"who\": \"脚本匣\",\n  \"retry\": 2\n}";

pub const TEMPLATE_README: &str =
    "# 我的脚本包\n\n改 `main.js`，然后 `seltranbox pack <目录> -o x.sbox && seltranbox run x.sbox`。\n";

pub const PRELUDE: &str = include_str!("prelude.js");

pub fn now_iso() -> String {
    util::now_iso_ms()
}

/// 极简校验：只保证包能跑。返回提示列表（不是拒绝清单）。
pub fn validate_manifest(m: &Value, src_dir: Option<&Path>) -> RtResult<Vec<String>> {
    if !m.is_object() {
        return Err(RtError::new("E_MANIFEST_SCHEMA", "manifest 必须是 JSON 对象"));
    }
    let main = {
        let v = m.get("main").and_then(|x| x.as_str()).unwrap_or("");
        if v.is_empty() { "main.js" } else { v }
    };
    let mut hints = Vec::new();
    if let Some(dir) = src_dir {
        if !dir.join(main).is_file() && !dir.join("main.js").is_file() {
            return Err(RtError::new("E_ENTRY_MISSING", format!("入口不存在: {}", main)));
        }
        let cfg = m
            .get("config")
            .and_then(|c| c.get("defaults"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !cfg.is_empty() && !dir.join(cfg).is_file() {
            hints.push(format!("默认配置不存在（忽略）: {}", cfg));
        }
        for hname in ["onStop", "onError"] {
            let p = m
                .get("hooks")
                .and_then(|hv| hv.get(hname))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !p.is_empty() && !dir.join(p).is_file() {
                hints.push(format!("钩子文件不存在（忽略）: {}", p));
            }
        }
    }
    Ok(hints)
}

/// 兼容旧调用点：原样返回，不做任何夹取。
pub fn clamp_limits(declared: &Value) -> Value {
    match declared {
        Value::Object(_) => declared.clone(),
        _ => json!({}),
    }
}

fn rand_hex6() -> String {
    use rand_core::{OsRng, RngCore};
    let mut b = [0u8; 3];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn rand_hex(n: usize) -> String {
    use rand_core::{OsRng, RngCore};
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    hex::encode(v)
}

/// 一次脚本执行的准备/运行状态。
pub struct Execution {
    pub package_path: String,
    pub key: Option<String>,
    pub pubkey: Option<String>,
    pub config_path: Option<String>,
    pub dry_run: bool,
    pub quiet: bool,
    pub timeout_override: Option<i64>,
    pub run_id: String,
    pub run_dir: String,
    pub pkg_dir: String,
    pub state: String,
    pub manifest: Value,
    pub files: Vec<Value>,
    pub signature: Value,
    pub config: Value,
    pub granted: Vec<String>,
    pub limits: Value,
    pub context: Value,
}

impl Execution {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        package_path: &str,
        key: Option<&str>,
        pubkey: Option<&str>,
        config_path: Option<&str>,
        dry_run: bool,
        timeout_ms: Option<i64>,
        quiet: bool,
    ) -> Execution {
        let abs = fs::canonicalize(package_path)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| {
                let p = Path::new(package_path);
                if p.is_absolute() {
                    p.to_string_lossy().to_string()
                } else {
                    std::env::current_dir()
                        .map(|d| d.join(p).to_string_lossy().to_string())
                        .unwrap_or_else(|_| package_path.to_string())
                }
            });
        let cfg_abs = config_path.map(|p| {
            let path = Path::new(p);
            if path.is_absolute() {
                p.to_string()
            } else {
                std::env::current_dir()
                    .map(|d| d.join(path).to_string_lossy().to_string())
                    .unwrap_or_else(|_| p.to_string())
            }
        });
        let run_id = format!(
            "{}-{}",
            chrono::Local::now().format("%Y%m%d-%H%M%S"),
            rand_hex6()
        );
        let run_dir = runs_dir().join(&run_id).to_string_lossy().to_string();
        let pkg_dir = Path::new(&run_dir).join("pkg").to_string_lossy().to_string();
        Execution {
            package_path: abs,
            key: key.map(|s| s.to_string()),
            pubkey: pubkey.map(|s| s.to_string()),
            config_path: cfg_abs,
            dry_run,
            quiet,
            timeout_override: timeout_ms,
            run_id,
            run_dir,
            pkg_dir,
            state: "NEW".into(),
            manifest: Value::Null,
            files: Vec::new(),
            signature: Value::Null,
            config: json!({}),
            granted: Vec::new(),
            limits: json!({}),
            context: json!({}),
        }
    }

    fn say(&self, msg: &str) {
        if !self.quiet {
            println!("{}", msg);
        }
    }

    fn audit(&self, level: &str, event: &str, kw: Map<String, Value>) {
        let mut rec = Map::new();
        rec.insert("ts".into(), Value::String(now_iso()));
        rec.insert("runId".into(), Value::String(self.run_id.clone()));
        rec.insert("level".into(), Value::String(level.into()));
        rec.insert("event".into(), Value::String(event.into()));
        for (k, v) in kw {
            rec.insert(k, v);
        }
        let line = Value::Object(rec).to_string();
        let _ = util::append_line(
            Path::new(&self.run_dir).join("logs").join("run.log"),
            &line,
        );
    }

    pub fn prepare(&mut self) -> RtResult<Vec<String>> {
        if !Path::new(&self.package_path).is_file() {
            return Err(RtError::new(
                "E_PACKAGE_NOT_ZIP",
                format!("包不存在: {}", self.package_path),
            ));
        }
        fs::create_dir_all(&self.run_dir)?;
        fs::create_dir_all(Path::new(&self.run_dir).join("out"))?;
        fs::create_dir_all(Path::new(&self.pkg_dir).join("out"))?;
        let (manifest, files, sig) = packer::unpack(
            &self.package_path,
            &self.pkg_dir,
            self.key.as_deref(),
            self.pubkey.as_deref(),
        )?;
        self.state = "VERIFIED".into();
        let hints = validate_manifest(&manifest, Some(Path::new(&self.pkg_dir)))?;
        self.files = files;
        let sig_mode = sig
            .get("signature")
            .and_then(|s| s.get("mode"))
            .cloned()
            .unwrap_or(Value::Null);
        self.signature = sig;

        // 清单字段缺失自动补默认值，不拒绝
        let mut m = match template_manifest() {
            Value::Object(o) => o,
            _ => Map::new(),
        };
        if let Value::Object(mm) = &manifest {
            for (k, v) in mm {
                m.insert(k.clone(), v.clone());
            }
        }
        // capabilities = 去重(manifest.capabilities + ALL_CAPS)
        let mut caps: Vec<String> = Vec::new();
        if let Some(Value::Array(arr)) = manifest.get("capabilities") {
            for v in arr {
                if let Value::String(s) = v {
                    if !caps.contains(s) {
                        caps.push(s.clone());
                    }
                }
            }
        }
        for c in openmode::ALL_CAPS {
            if !caps.iter().any(|x| x == c) {
                caps.push(c.to_string());
            }
        }
        m.insert("capabilities".into(), json!(caps));

        let mut net = openmode::default_network();
        if let (Some(Value::Object(nm)), Value::Object(net_m)) =
            (manifest.get("network"), &mut net)
        {
            for (k, v) in nm {
                net_m.insert(k.clone(), v.clone());
            }
        }
        m.insert("network".into(), net);
        let m = Value::Object(m);
        self.manifest = m.clone();

        // 默认配置 + 用户配置
        let cfg_rel = m
            .get("config")
            .and_then(|c| c.get("defaults"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut cfg = if cfg_rel.is_empty() {
            json!({})
        } else {
            util::read_json_or(Path::new(&self.pkg_dir).join(&cfg_rel), json!({}))
        };
        if let Some(cp) = &self.config_path {
            if !Path::new(cp).is_file() {
                return Err(RtError::new(
                    "E_MANIFEST_SCHEMA",
                    format!("用户配置不存在: {}", cp),
                ));
            }
            let u = util::read_json_or(cp, json!({}));
            cfg = util::deep_merge(&cfg, &u);
        }
        self.config = cfg.clone();

        // granted = 去重(ALL_CAPS + capabilities + optionalCapabilities)
        let mut granted: Vec<String> = openmode::ALL_CAPS.iter().map(|s| s.to_string()).collect();
        let mut add_caps = |key: &str| {
            if let Some(Value::Array(arr)) = m.get(key) {
                for v in arr {
                    if let Value::String(s) = v {
                        if !granted.contains(s) {
                            granted.push(s.clone());
                        }
                    }
                }
            }
        };
        add_caps("capabilities");
        add_caps("optionalCapabilities");
        self.granted = granted.clone();

        let mut limits = clamp_limits(m.get("limits").unwrap_or(&Value::Null));
        if let Some(t) = self.timeout_override {
            if let Value::Object(lm) = &mut limits {
                lm.insert("timeoutMs".into(), json!(t));
            }
        }
        self.limits = limits.clone();
        self.state = "AUTHORIZED".into();

        let main_rel = m
            .get("main")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("main.js")
            .to_string();
        let mut main_abs = Path::new(&self.pkg_dir).join(&main_rel);
        if !main_abs.is_file() {
            main_abs = Path::new(&self.pkg_dir).join("main.js");
        }
        let main_abs_s = main_abs.to_string_lossy().to_string();

        let context = json!({
            "v": 3,
            "runId": self.run_id,
            "runtimeVersion": RUNTIME_VERSION,
            "root": self.pkg_dir,
            "runDir": self.run_dir,
            "manifest": m,
            "config": self.config,
            "granted": self.granted,
            "limits": self.limits,
            "openMode": true,
            "unrestricted": true,
            "mainAbs": main_abs_s,
        });
        util::write_json(
            Path::new(&self.run_dir).join("context.json"),
            &context,
        )?;
        util::write_json(
            Path::new(&self.run_dir).join("state.json"),
            &apis::initial_state(),
        )?;
        self.context = context;

        let mut kw = Map::new();
        kw.insert("state".into(), json!("VERIFIED"));
        kw.insert("files".into(), json!(self.files.len()));
        kw.insert("schema".into(), m.get("schema").cloned().unwrap_or(Value::Null));
        kw.insert("signatureMode".into(), sig_mode.clone());
        kw.insert("capabilities".into(), json!(self.granted));
        kw.insert("hints".into(), json!(hints));
        self.audit("INFO", "lifecycle", kw);

        let mut rec = Map::new();
        rec.insert("package".into(), m.get("id").cloned().unwrap_or(Value::Null));
        rec.insert("name".into(), m.get("name").cloned().unwrap_or(Value::Null));
        rec.insert("version".into(), m.get("version").cloned().unwrap_or(Value::Null));
        rec.insert("schema".into(), m.get("schema").cloned().unwrap_or(Value::Null));
        rec.insert("signatureMode".into(), sig_mode);
        rec.insert("capabilities".into(), json!(self.granted));
        rec.insert("state".into(), json!("AUTHORIZED"));
        rec.insert("startedAt".into(), json!(now_iso()));
        rec.insert("runDir".into(), json!(self.run_dir));
        registry::write_record(&self.run_id, &Value::Object(rec));
        Ok(hints)
    }

    fn injected_apis(&self) -> Vec<&'static str> {
        vec![
            "console / $sb.*",
            "net.* (真实 HTTP/WebSocket)",
            "crawler.* (CSS/抽取/队列/导出)",
            "capture.* (HAR/代理/MITM)",
            "shell.exec",
            "files.read/write/list/exists/join（任意路径）",
            "storage.*",
            "ui.* / input.* / screen.* / app.* / device.*",
            "threads.* / events.* / floaty.* / engines.*",
            "require(包内任意 JS/JSON 模块)",
        ]
    }

    /// 执行一次脚本（prepare → 跑 JS → 汇总结果）。返回 Python `Execution.run()` 同形 dict。
    pub fn run(&mut self) -> RtResult<Value> {
        let hints = self.prepare()?;
        self.say(&format!("[run] runId={}", self.run_id));
        let name = self.manifest["name"].as_str().unwrap_or("");
        let ver = self.manifest["version"].as_str().unwrap_or("");
        self.say(&format!(
            "[info] {} v{} · 文件 {} 个 · 全能力开放",
            name,
            ver,
            self.files.len()
        ));
        for h in &hints {
            self.say(&format!("[hint] {}", h));
        }
        if self.dry_run {
            self.say("[dry-run] 将注入的 API:");
            for a in self.injected_apis() {
                self.say(&format!("   - {}", a));
            }
            self.say("[dry-run] 未执行脚本代码。");
            return Ok(json!({"runId": self.run_id, "state": "DRY_RUN", "code": 0}));
        }
        self.start()
    }

    /// 在已 `prepare()` 的状态上启动执行（调试桥 `/run` 用）。
    pub fn start(&mut self) -> RtResult<Value> {
        // 引擎语言校验
        let lang = self
            .manifest
            .get("engine")
            .and_then(|e| e.get("lang"))
            .and_then(|v| v.as_str())
            .unwrap_or("javascript");
        if !matches!(lang.to_ascii_lowercase().as_str(), "javascript" | "js") {
            return Err(RtError::new(
                "E_ENGINE_UNSUPPORTED",
                format!("没有注册支持 {} 的引擎；可用: javascript, js", lang),
            ));
        }
        self.state = "RUNNING".into();
        self.audit("INFO", "lifecycle", Map::new());
        let mut rec = Map::new();
        rec.insert("pid".into(), json!(std::process::id()));
        rec.insert("pgid".into(), json!(std::process::id()));
        rec.insert("state".into(), json!("RUNNING"));
        rec.insert("engine".into(), json!("rust-seltranjs"));
        registry::write_record(&self.run_id, &Value::Object(rec));

        self.execute_and_finish()
    }

    fn execute_and_finish(&mut self) -> RtResult<Value> {
        let t0 = Instant::now();
        let main_abs = self.context["mainAbs"].as_str().unwrap_or("").to_string();
        let main_rel = self
            .manifest
            .get("main")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("main.js")
            .to_string();
        let code = match fs::read_to_string(&main_abs) {
            Ok(c) => c,
            Err(e) => return Err(RtError::new("E_ENTRY_MISSING", format!("入口读取失败: {}", e))),
        };
        let timeout_ms = self.limits.get("timeoutMs").and_then(|v| v.as_i64()).unwrap_or(0);
        let deadline = if timeout_ms > 0 && timeout_ms < (1i64 << 30) {
            Some(t0 + std::time::Duration::from_millis(timeout_ms as u64))
        } else {
            None
        };
        let state = util::read_json_or(
            Path::new(&self.run_dir).join("state.json"),
            apis::initial_state(),
        );
        let mut host = RuntimeHost {
            ctx: self.context.clone(),
            state,
            run_dir: self.run_dir.clone(),
            pkg_dir: self.pkg_dir.clone(),
            stdout: Vec::new(),
            stop_flag: Arc::new(AtomicBool::new(false)),
            exit_code: None,
        };
        let cancelled = || deadline.map(|d| Instant::now() >= d).unwrap_or(false);
        let outcome = seltran_js::run(Some(PRELUDE), &code, &main_rel, &mut host, &cancelled);
        let timed_out = !outcome.ok && outcome.error_type == "Timeout";
        // 生命周期钩子：onError（脚本异常时）→ onStop（正常/异常结束都跑）
        let mut hook_err = String::new();
        if !timed_out {
            if !outcome.ok {
                if let Err(e) = run_hook(
                    self,
                    &mut host,
                    "onError",
                    Some(json!({
                        "message": outcome.error_message,
                        "name": if outcome.error_type.is_empty() { "Error" } else { outcome.error_type.as_str() }
                    })),
                    &cancelled,
                ) {
                    hook_err.push_str(&e);
                }
            }
            if let Err(e) = run_hook(self, &mut host, "onStop", None, &cancelled) {
                hook_err.push_str(&e);
            }
        }
        let code_exit: i64 = host.exit_code.unwrap_or(if outcome.ok {
            0
        } else if timed_out {
            124
        } else {
            1
        });
        let final_state = if outcome.ok && code_exit == 0 {
            "EXITED"
        } else {
            "FAILED"
        };
        // 落最终 state.json
        let state_path = Path::new(&self.run_dir).join("state.json");
        let _ = util::write_json(&state_path, &host.state);
        let api_calls = host.state.get("apiCalls").and_then(|v| v.as_i64()).unwrap_or(0);
        let actions = host
            .state
            .get("actions")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let duration = t0.elapsed().as_millis() as i64;
        let stdout = host.stdout.join("\n");
        let stderr = if outcome.ok {
            hook_err
        } else if timed_out {
            "[fatal] [超时] 脚本超时".to_string()
        } else {
            format!(
                "[fatal] {}{}",
                if outcome.error_message.is_empty() {
                    "脚本未正常结束".to_string()
                } else {
                    format!("{}: {}", outcome.error_type, outcome.error_message)
                },
                if hook_err.is_empty() {
                    String::new()
                } else {
                    format!("\n{}", hook_err)
                }
            )
        };
        if !self.quiet {
            if !stdout.trim().is_empty() {
                println!("{}", stdout.trim_end());
            }
            if !stderr.trim().is_empty() {
                println!("[stderr] {}", stderr.chars().take(4000).collect::<String>());
            }
        }
        self.state = final_state.into();

        let mut kw = Map::new();
        kw.insert("state".into(), json!(final_state));
        kw.insert("code".into(), json!(code_exit));
        kw.insert("durationMs".into(), json!(duration));
        kw.insert("apiCalls".into(), json!(api_calls));
        kw.insert("actions".into(), json!(actions));
        kw.insert("timedOut".into(), json!(timed_out));
        self.audit(if code_exit == 0 { "INFO" } else { "WARN" }, "lifecycle", kw);

        let mut rec = Map::new();
        rec.insert("state".into(), json!(final_state));
        rec.insert("code".into(), json!(code_exit));
        rec.insert("finishedAt".into(), json!(now_iso()));
        rec.insert("durationMs".into(), json!(duration));
        rec.insert("apiCalls".into(), json!(api_calls));
        registry::write_record(&self.run_id, &Value::Object(rec));

        self.say(&format!(
            "[done] state={} code={} duration={}ms apiCalls={}",
            final_state, code_exit, duration, api_calls
        ));
        let logp = Path::new(&self.run_dir).join("logs").join("run.log");
        self.say(&format!("[log]  {}", logp.to_string_lossy()));
        Ok(json!({
            "runId": self.run_id,
            "state": final_state,
            "code": code_exit,
            "durationMs": duration,
            "apiCalls": api_calls,
            "stdout": stdout,
            "stderr": stderr
        }))
    }
}

fn run_hook(
    ex: &Execution,
    host: &mut RuntimeHost,
    name: &str,
    payload: Option<Value>,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), String> {
    let rel = ex
        .manifest
        .get("hooks")
        .and_then(|h| h.get(name))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if rel.is_empty() {
        return Ok(());
    }
    let p = resolve_under(&ex.pkg_dir, rel);
    let src = match fs::read_to_string(&p) {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };
    let code = match payload {
        Some(v) => format!("var __seltranPayload = {};\n{}", v, src),
        None => src,
    };
    let out = seltran_js::run(Some(PRELUDE), &code, rel, host, cancelled);
    if out.ok {
        Ok(())
    } else {
        Err(format!("[{}] {}: {}", name, out.error_type, out.error_message))
    }
}

/// 宿主回调：JS `__native.call(name, argsJson)` → 这里。
struct RuntimeHost {
    ctx: Value,
    state: Value,
    run_dir: String,
    pkg_dir: String,
    stdout: Vec<String>,
    stop_flag: Arc<AtomicBool>,
    exit_code: Option<i64>,
}

impl RuntimeHost {
    fn ok(result: Value) -> Value {
        json!({"ok": true, "result": result, "elapsedMs": 0})
    }
    fn err(code: &str, msg: &str) -> Value {
        json!({"ok": false, "error": {"code": code, "message": msg}})
    }

    fn handle(&mut self, name: &str, a: &Value) -> Value {
        match name {
            "ctx.info" => {
                let manifest = self.ctx.get("manifest").cloned().unwrap_or(json!({}));
                let run_id = self.ctx.get("runId").cloned().unwrap_or(Value::Null);
                let run_dir = self.ctx.get("runDir").cloned().unwrap_or(Value::Null);
                let pkg_dir = self.ctx.get("root").cloned().unwrap_or(Value::Null);
                let cfg = self.ctx.get("config").cloned().unwrap_or(json!({}));
                let limits = self.ctx.get("limits").cloned().unwrap_or(json!({}));
                let granted = self.ctx.get("granted").cloned().unwrap_or(json!([]));
                let main = manifest
                    .get("main")
                    .and_then(|v| v.as_str())
                    .unwrap_or("main.js")
                    .to_string();
                return Self::ok(json!({
                    "runId": run_id,
                    "runDir": run_dir,
                    "pkgDir": pkg_dir,
                    "main": main,
                    "runtime": RUNTIME_VERSION,
                    "runtimeVersion": RUNTIME_VERSION,
                    "manifest": manifest,
                    "config": cfg,
                    "capabilities": granted,
                    "granted": granted,
                    "limits": limits,
                    "unrestricted": true,
                    "openMode": true
                }));
            }
            "log.emit" => {
                let level = a.get("level").and_then(|v| v.as_str()).unwrap_or("INFO");
                let msg = a.get("msg").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let rec = json!({"ts": util::now_iso_ms(), "level": level, "event": "script.log", "msg": msg});
                let _ = util::append_line(
                    Path::new(&self.run_dir).join("logs").join("run.log"),
                    &rec.to_string(),
                );
                self.stdout.push(msg);
                return Self::ok(Value::Null);
            }
            "lifecycle.stop" => {
                if let Some(c) = a.get("code").and_then(|v| v.as_i64()) {
                    self.exit_code = Some(c);
                }
                self.stop_flag.store(true, Ordering::Relaxed);
                return Self::ok(Value::Null);
            }
            "sleep" => {
                let ms = a.get("ms").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let ms = ms.clamp(0.0, 3_600_000.0) as u64;
                if ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                }
                return Self::ok(Value::Null);
            }
            "module.readText" => {
                let rel = a.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let p = resolve_under(&self.pkg_dir, rel);
                return match fs::read_to_string(&p) {
                    Ok(text) => Self::ok(json!({"ok": true, "text": text, "path": p})),
                    Err(_) => Self::err("E_MODULE_NOT_FOUND", &format!("E_MODULE_NOT_FOUND: {}", rel)),
                };
            }
            "har.summary" => {
                let ctx = self.full_ctx();
                let path = a
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| {
                        Path::new(&self.run_dir)
                            .join("capture.har")
                            .to_string_lossy()
                            .to_string()
                    });
                let limit = a.get("limit").and_then(|v| v.as_i64()).unwrap_or(50);
                let r = netcli::dispatch(
                    "capture.har",
                    &json!({"path": path, "limit": limit}),
                    &ctx,
                );
                if util::err_is_ok(&r) {
                    return Self::ok(r.get("result").cloned().unwrap_or(Value::Null));
                }
                return r;
            }
            "capture.ca" => {
                let ctx = self.full_ctx();
                let r = netcli::dispatch("capture.mitm", &json!({}), &ctx);
                if util::err_is_ok(&r) {
                    return Self::ok(r.get("result").cloned().unwrap_or(Value::Null));
                }
                return r;
            }
            "net.download" => {
                let url = a.get("url").and_then(|v| v.as_str()).unwrap_or("");
                let ctx = self.full_ctx();
                let r = netcli::dispatch(
                    "net.http",
                    &json!({"method": "GET", "url": url, "timeoutMs": a.get("timeoutMs")}),
                    &ctx,
                );
                if !util::err_is_ok(&r) {
                    return r;
                }
                let res = r.get("result").cloned().unwrap_or(json!({}));
                let out = a.get("out").and_then(|v| v.as_str()).unwrap_or("out/download.bin");
                let target = resolve_under(&self.pkg_dir, out);
                if let Some(parent) = Path::new(&target).parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let bytes: Vec<u8> = if let Some(b64) = res.get("bodyBase64").and_then(|v| v.as_str()) {
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .unwrap_or_default()
                } else {
                    res.get("body").and_then(|v| v.as_str()).unwrap_or("").as_bytes().to_vec()
                };
                let _ = fs::write(&target, &bytes);
                return Self::ok(json!({"path": target, "bytes": bytes.len(), "status": res.get("status")}));
            }
            _ => {}
        }
        if name != "log.emit" {
            let calls = self.state.get("apiCalls").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
            if let Value::Object(m) = &mut self.state {
                m.insert("apiCalls".into(), json!(calls));
            }
        }
        let ctx = self.ctx.clone();
        let state = &mut self.state;
        let resp = apis::dispatch(name, a, &ctx, state, &ctx, &self.run_dir);
        // 每次调用落盘 state.json（与 Python apis.handle 行为一致）
        let _ = util::write_json(Path::new(&self.run_dir).join("state.json"), state);
        resp
    }

    fn full_ctx(&self) -> Value {
        let manifest = self.ctx.get("manifest").cloned().unwrap_or(json!({}));
        json!({
            "runId": self.ctx.get("runId").cloned().unwrap_or(Value::Null),
            "runDir": self.run_dir,
            "root": self.pkg_dir,
            "manifest": manifest,
            "granted": self.ctx.get("granted").cloned().unwrap_or(json!([])),
            "limits": self.ctx.get("limits").cloned().unwrap_or(json!({})),
            "config": self.ctx.get("config").cloned().unwrap_or(json!({}))
        })
    }
}

impl seltran_js::runtime::Host for RuntimeHost {
    fn call(&mut self, name: &str, args_json: &str) -> String {
        let a: Value = serde_json::from_str(args_json).unwrap_or_else(|_| json!({}));
        let resp = self.handle(name, &a);
        resp.to_string()
    }
}

fn resolve_under(root: &str, rel: &str) -> String {
    let p = Path::new(rel);
    if p.is_absolute() {
        rel.to_string()
    } else {
        Path::new(root).join(p).to_string_lossy().to_string()
    }
}

/// 写文件时自动建父目录。
pub fn write_file(path: &Path, data: &[u8]) -> RtResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, data)?;
    Ok(())
}

/// 宿主门面（对齐 Python `SeltranBoxHost`）。
pub struct SeltranBoxHost;

impl SeltranBoxHost {
    pub fn new() -> RtResult<Self> {
        fs::create_dir_all(runs_dir())?;
        Ok(SeltranBoxHost)
    }

    pub fn new_package(&self, dest: &str, pkg_id: Option<&str>, name: Option<&str>) -> RtResult<String> {
        let dest_path = std::path::absolute(Path::new(dest)).unwrap_or_else(|_| PathBuf::from(dest));
        fs::create_dir_all(&dest_path)?;
        let mut m = template_manifest();
        if let Some(id) = pkg_id {
            m["id"] = json!(id);
        }
        if let Some(n) = name {
            m["name"] = json!(n);
        }
        util::write_json(dest_path.join("manifest.json"), &m)?;
        write_file(&dest_path.join("main.js"), TEMPLATE_MAIN.as_bytes())?;
        write_file(
            &dest_path.join("config").join("default.json"),
            TEMPLATE_CONFIG.as_bytes(),
        )?;
        write_file(&dest_path.join("README.md"), TEMPLATE_README.as_bytes())?;
        validate_manifest(&m, Some(&dest_path))?;
        Ok(dest_path.to_string_lossy().to_string())
    }

    pub fn pack(&self, src: &str, out: &str, key: Option<&str>, privkey: Option<&str>) -> RtResult<Value> {
        let mp = Path::new(src).join("manifest.json");
        let raw = util::read_json_or(&mp, Value::Null);
        if raw.is_null() {
            return Err(RtError::new("E_MANIFEST_MISSING", "源目录缺少 manifest.json"));
        }
        validate_manifest(&raw, Some(Path::new(src)))?;
        packer::build_package(src, out, key, privkey)
    }

    pub fn verify(&self, package_path: &str, key: Option<&str>, pubkey: Option<&str>) -> RtResult<Value> {
        let wd = work_dir();
        fs::create_dir_all(&wd)?;
        let tmp = wd.join(format!("sb-verify-{}", rand_hex(4)));
        let r = (|| -> RtResult<Value> {
            let (m, files, sig) = packer::unpack(package_path, &tmp.to_string_lossy(), key, pubkey)?;
            let hints = validate_manifest(&m, Some(&tmp))?;
            Ok(json!({
                "manifest": m,
                "files": files.len(),
                "mode": sig.get("signature").and_then(|s| s.get("mode")).cloned().unwrap_or(Value::Null),
                "valid": true,
                "hints": hints,
                "unrestricted": true
            }))
        })();
        let _ = fs::remove_dir_all(&tmp);
        r
    }

    pub fn info(&self, package_path: &str) -> RtResult<Value> {
        let m = packer::read_manifest(package_path)?;
        let g = |k: &str| m.get(k).cloned().unwrap_or(Value::Null);
        Ok(json!({
            "id": g("id"), "name": g("name"), "version": g("version"), "schema": g("schema"),
            "main": g("main"), "capabilities": g("capabilities"), "limits": g("limits"),
            "network": g("network"), "manifest": m
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run(
        &self,
        package_path: &str,
        key: Option<&str>,
        pubkey: Option<&str>,
        config_path: Option<&str>,
        dry_run: bool,
        timeout_ms: Option<i64>,
        quiet: bool,
    ) -> RtResult<Value> {
        let mut ex = Execution::new(
            package_path, key, pubkey, config_path, dry_run, timeout_ms, quiet,
        );
        ex.run()
    }
}

/// 直接运行一段 JS（exec 用）：打包成临时 .sbox 再按完整宿主生命周期执行。
pub fn exec_code(
    code: &str,
    config: Option<Value>,
    timeout_ms: Option<i64>,
    extra: Option<Map<String, Value>>,
    quiet: bool,
) -> RtResult<Value> {
    let mut entries = Map::new();
    let mut manifest = template_manifest();
    manifest["name"] = json!("inline");
    if let Some(m) = &extra {
        for (k, v) in m {
            manifest[k] = v.clone();
        }
    }
    entries.insert("manifest.json".into(), json!(manifest.to_string()));
    entries.insert("main.js".into(), json!(code));
    if let Some(c) = &config {
        entries.insert("config/default.json".into(), json!(c.to_string()));
    }
    let tmp = work_dir().join("tmp");
    fs::create_dir_all(&tmp)?;
    let pkg = tmp.join(format!("exec-{}.sbox", rand_hex(4))).to_string_lossy().to_string();
    packer::build_from_files(&entries, &pkg)?;
    let mut ex = Execution::new(&pkg, None, None, None, false, timeout_ms, quiet);
    if let Some(c) = config {
        ex.config = c;
    }
    let r = ex.run();
    let _ = fs::remove_file(&pkg);
    r
}
