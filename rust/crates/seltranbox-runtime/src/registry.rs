//! SeltranBox 运行实例注册表 —— `seltranbox/runtime/registry.py` 的 Rust 移植。
//!
//! 每次执行在 `<work_dir>/runs/<runId>/process.json` 留一份进程记录，
//! `ps / stop / logs / clean` 可跨进程管理，调试桥与调度器复用同一根目录。
//!
//! 工作目录推导：`SELTRANBOX_HOME` 非空时直接作为 `.seltranbox` 根；
//! 否则从可执行文件/当前目录向上寻找含 `seltranbox/runtime` 的仓库根，
//! 用 `<repo>/seltranbox/.seltranbox`（对齐 Python `PROJECT_DIR/.seltranbox`）；
//! 都找不到时退回 `<cwd>/.seltranbox`。

use crate::util;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// `.seltranbox` 根目录（环境变量 `SELTRANBOX_HOME` 优先；否则模块级缓存默认推导）。
pub fn work_dir() -> PathBuf {
    if let Ok(v) = std::env::var("SELTRANBOX_HOME") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    static DEFAULT: OnceLock<PathBuf> = OnceLock::new();
    DEFAULT.get_or_init(compute_default_work_dir).clone()
}

fn compute_default_work_dir() -> PathBuf {
    let mut starts: Vec<PathBuf> = Vec::new();
    if let Some(exe) = std::env::current_exe().ok() {
        if let Some(parent) = exe.parent() {
            starts.push(parent.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    for start in &starts {
        for anc in start.ancestors() {
            if anc.join("rust").join("crates").join("seltranbox-runtime").is_dir()
                || anc.join("seltranbox").join("scripts").is_dir()
            {
                return anc.join("seltranbox").join(".seltranbox");
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        return cwd.join(".seltranbox");
    }
    PathBuf::from(".seltranbox")
}

/// `<work_dir>/runs`。
pub fn runs_dir() -> PathBuf {
    work_dir().join("runs")
}

/// `<work_dir>/incoming`（调试桥推送包落点）。
pub fn incoming_dir() -> PathBuf {
    work_dir().join("incoming")
}

fn run_path(run_id: &str, name: &str) -> PathBuf {
    runs_dir().join(run_id).join(name)
}

fn now() -> String {
    util::now_iso_ms()
}

fn pid_of(v: Option<&Value>) -> u32 {
    match v {
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|x| x.min(u32::MAX as u64) as u32)
            .or_else(|| {
                n.as_f64().map(|f| {
                    if f > 0.0 && f.is_finite() {
                        f as u32
                    } else {
                        0
                    }
                })
            })
            .unwrap_or(0),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|x| *x > 0)
            .map(|x| x.min(u32::MAX as i64) as u32)
            .unwrap_or(0),
        Some(Value::Bool(true)) => 1,
        _ => 0,
    }
}

/// 写 `process.json`：读取旧记录合并字段，强制写回 `runId`。
pub fn write_record(run_id: &str, fields: &Value) {
    let p = run_path(run_id, "process.json");
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut rec: Map<String, Value> = if p.is_file() {
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            })
            .unwrap_or_default()
    } else {
        Map::new()
    };
    if let Some(fm) = fields.as_object() {
        for (k, v) in fm {
            rec.insert(k.clone(), v.clone());
        }
    }
    rec.insert("runId".to_string(), Value::String(run_id.to_string()));
    let _ = util::write_json(&p, &Value::Object(rec));
}

/// 读 `process.json`；缺失或非法 JSON 返回 `None`。
pub fn get_record(run_id: &str) -> Option<Value> {
    let p = run_path(run_id, "process.json");
    if !p.is_file() {
        return None;
    }
    let s = fs::read_to_string(&p).ok()?;
    serde_json::from_str::<Value>(&s).ok()
}

#[cfg(windows)]
fn is_alive_platform(pid: u32) -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(
            desired_access: u32,
            inherit_handle: i32,
            process_id: u32,
        ) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    // PROCESS_QUERY_LIMITED_INFORMATION，与 Python ctypes 兜底一致
    unsafe {
        let h = OpenProcess(0x1000, 0, pid);
        if h.is_null() {
            false
        } else {
            CloseHandle(h);
            true
        }
    }
}

#[cfg(unix)]
fn is_alive_platform(pid: u32) -> bool {
    if std::path::Path::new("/proc").is_dir() {
        return std::path::Path::new("/proc").join(pid.to_string()).exists();
    }
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(any(windows, unix)))]
fn is_alive_platform(_pid: u32) -> bool {
    false
}

/// 判断进程是否存活（pid 为 0 恒 false）。
pub fn is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    is_alive_platform(pid)
}

/// 列出最近运行记录（按 runId 倒序，附 `_alive` 字段）。
pub fn list_runs(limit: usize, alive_only: bool) -> Vec<Value> {
    let runs = runs_dir();
    if !runs.is_dir() || limit == 0 {
        return Vec::new();
    }
    let mut names: Vec<String> = match fs::read_dir(&runs) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => return Vec::new(),
    };
    names.sort_by(|a, b| b.cmp(a));
    let cap = limit.saturating_mul(3).max(limit);
    names.truncate(cap);

    let mut out = Vec::new();
    for run_id in names {
        let rec = match get_record(&run_id) {
            Some(r) if util::truthy(&r) => r,
            _ => continue,
        };
        let mut obj = match rec {
            Value::Object(m) => m,
            _ => continue,
        };
        let pid = pid_of(obj.get("pid"));
        let running = obj.get("state").and_then(|v| v.as_str()) == Some("RUNNING");
        let alive = is_alive(pid) && running;
        obj.insert("_alive".to_string(), Value::Bool(alive));
        if alive_only && !alive {
            continue;
        }
        out.push(Value::Object(obj));
        if out.len() >= limit {
            break;
        }
    }
    out
}

/// 追加一条 lifecycle 事件到 `<runDir>/logs/run.log`（目录不存在则跳过）。
pub fn append_lifecycle(run_id: &str, level: &str, state: &str, kw: &Value) {
    let mut rec = Map::new();
    rec.insert("ts".to_string(), Value::String(now()));
    rec.insert("runId".to_string(), Value::String(run_id.to_string()));
    rec.insert("level".to_string(), Value::String(level.to_string()));
    rec.insert("event".to_string(), Value::String("lifecycle".to_string()));
    rec.insert("state".to_string(), Value::String(state.to_string()));
    if let Some(m) = kw.as_object() {
        for (k, v) in m {
            rec.insert(k.clone(), v.clone());
        }
    }
    let p = run_path(run_id, "logs/run.log");
    let parent_ok = p
        .parent()
        .map(|parent| parent.is_dir())
        .unwrap_or(false);
    if !parent_ok {
        return;
    }
    if let Ok(line) = serde_json::to_string(&Value::Object(rec)) {
        let _ = util::append_line(&p, &line);
    }
}

#[cfg(windows)]
fn taskkill(pid: u32, force: bool) -> bool {
    let mut cmd = Command::new("taskkill");
    cmd.args(["/PID", &pid.to_string(), "/T"]);
    if force {
        cmd.arg("/F");
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(windows)]
fn signal_term(pid: u32, _pgid: u32) {
    // Python 在 Windows 上 os.kill(pid, SIGTERM) 即 TerminateProcess；
    // 用 taskkill /F /T 对齐立即终止语义（并回收子进程树）。
    let _ = taskkill(pid, true);
}

#[cfg(windows)]
fn signal_kill(pid: u32, _pgid: u32) {
    let _ = taskkill(pid, true);
}

#[cfg(unix)]
fn send_signal(pid: u32, pgid: u32, sig: &str) -> bool {
    let group = if pgid != 0 { pgid } else { pid };
    let neg = format!("-{group}");
    let mut cmd = Command::new("kill");
    cmd.args(["-s", sig, "--", &neg])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    if ok {
        return true;
    }
    Command::new("kill")
        .args(["-s", sig, "--", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(unix)]
fn signal_term(pid: u32, pgid: u32) {
    let _ = send_signal(pid, pgid, "TERM");
}

#[cfg(unix)]
fn signal_kill(pid: u32, pgid: u32) {
    let _ = send_signal(pid, pgid, "KILL");
}

#[cfg(not(any(windows, unix)))]
fn signal_term(_pid: u32, _pgid: u32) {}

#[cfg(not(any(windows, unix)))]
fn signal_kill(_pid: u32, _pgid: u32) {}

/// 优雅停止一次执行：返回 `{ok, state, forced}` 或 `{ok:false,error,message}`。
pub fn stop(run_id: &str, grace: f64) -> Value {
    let rec = match get_record(run_id) {
        Some(r) if r.is_object() && util::truthy(&r) => r,
        _ => {
            return json!({
                "ok": false, "error": "E_NOT_FOUND",
                "message": format!("没有运行记录: {run_id}")
            });
        }
    };
    let pid = pid_of(rec.get("pid"));
    let pgid = pid_of(rec.get("pgid"));
    let cur_state = rec.get("state").cloned();
    let state_running = cur_state.as_ref().and_then(|v| v.as_str()) == Some("RUNNING");

    if !state_running || pid == 0 || !is_alive(pid) {
        let st = match cur_state {
            Some(v) => v,
            None => json!("EXITED"),
        };
        write_record(run_id, &json!({"state": st, "stoppedAt": now()}));
        return json!({
            "ok": true, "state": st, "forced": false, "alreadyDone": true
        });
    }

    signal_term(pid, pgid);
    let grace = if grace.is_finite() && grace > 0.0 { grace } else { 0.0 };
    let deadline = Instant::now() + Duration::from_secs_f64(grace);
    while Instant::now() < deadline && is_alive(pid) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let forced = is_alive(pid);
    if forced {
        signal_kill(pid, pgid);
    }

    let final_state = "STOPPED";
    write_record(
        run_id,
        &json!({"state": final_state, "stoppedAt": now(), "forcedKill": forced}),
    );
    append_lifecycle(
        run_id,
        "INFO",
        final_state,
        &json!({
            "forcedKill": forced,
            "graceMs": (grace * 1000.0) as i64,
            "source": "registry.stop"
        }),
    );
    json!({"ok": true, "state": final_state, "forced": forced})
}

/// 读运行日志（JSON 行），返回 `Value::Array`。
///
/// `tail` 为 `Some(n)` 时取最后 n 条（`Some(0)` 返回空）；为 `None` 时对齐
/// Python 默认 `limit=2000`，取前 2000 条。每条附 `_line` 为文件行号。
pub fn read_log(run_id: &str, since: i64, level: Option<&str>, tail: Option<usize>) -> Value {
    let p = run_path(run_id, "logs/run.log");
    if !p.is_file() {
        return json!([]);
    }
    let bytes = match fs::read(&p) {
        Ok(b) => b,
        Err(_) => return json!([]),
    };
    let text = String::from_utf8_lossy(&bytes);
    let lvl_filter = level
        .filter(|s| !s.is_empty())
        .map(|s| s.to_uppercase());
    let mut out: Vec<Value> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if (i as i64) < since {
            continue;
        }
        let mut d = match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(m)) => Value::Object(m),
            _ => continue,
        };
        if let Some(ref want) = lvl_filter {
            let got = d.get("level").and_then(|v| v.as_str());
            if got != Some(want.as_str()) {
                continue;
            }
        }
        if let Some(obj) = d.as_object_mut() {
            obj.insert("_line".to_string(), json!(i));
        }
        out.push(d);
        if tail.is_none() && out.len() >= 2000 {
            break;
        }
    }
    if let Some(n) = tail {
        if n == 0 {
            out.clear();
        } else if out.len() > n {
            out = out.split_off(out.len() - n);
        }
    }
    Value::Array(out)
}

/// 清理历史运行目录，保留最近 `keep` 条（正在运行的不删）。
pub fn clean(keep: usize) -> Value {
    let runs = runs_dir();
    if !runs.is_dir() {
        return json!({"removed": 0});
    }
    let mut names: Vec<String> = match fs::read_dir(&runs) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => return json!({"removed": 0}),
    };
    names.sort_by(|a, b| b.cmp(a));
    let total = names.len();
    let mut removed = 0usize;
    for (i, run_id) in names.iter().enumerate() {
        if i < keep {
            continue;
        }
        if let Some(rec) = get_record(run_id) {
            if rec.get("state").and_then(|v| v.as_str()) == Some("RUNNING") {
                let pid = pid_of(rec.get("pid"));
                if is_alive(pid) {
                    continue;
                }
            }
        }
        let p = runs.join(run_id);
        if p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        }
        removed += 1;
    }
    json!({"removed": removed, "kept": keep.min(total)})
}

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "sb-registry-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            n
        ));
        let _ = fs::create_dir_all(&d);
        d
    }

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

    #[test]
    fn write_get_list_records() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tmp_dir("runs");
        let _env = EnvGuard::set(&dir);

        let run_id = "20261227-000001-abc123";
        write_record(
            run_id,
            &json!({"state": "AUTHORIZED", "package": "com.demo", "name": "示例"}),
        );
        let r1 = get_record(run_id).expect("record exists");
        assert_eq!(r1["runId"], run_id);
        assert_eq!(r1["state"], "AUTHORIZED");
        assert_eq!(r1["package"], "com.demo");

        write_record(
            run_id,
            &json!({"state": "RUNNING", "pid": std::process::id(), "code": 0}),
        );
        let r2 = get_record(run_id).expect("record exists");
        assert_eq!(r2["state"], "RUNNING");
        assert_eq!(r2["package"], "com.demo", "旧字段应保留");
        assert_eq!(r2["code"], 0);

        let all = list_runs(10, false);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0]["runId"], run_id);
        assert_eq!(all[0]["_alive"], true);

        let alive = list_runs(10, true);
        assert_eq!(alive.len(), 1);

        // 非 RUNNING 不算 alive
        write_record(run_id, &json!({"state": "EXITED"}));
        assert!(list_runs(10, true).is_empty());
        assert_eq!(list_runs(10, false)[0]["_alive"], false);

        assert!(get_record("missing-run").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_log_and_stop_missing() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tmp_dir("log");
        let _env = EnvGuard::set(&dir);

        let run_id = "log-run";
        let log_dir = dir.join("runs").join(run_id).join("logs");
        fs::create_dir_all(&log_dir).unwrap();
        let lines = [
            json!({"level": "INFO", "event": "api", "n": 1}).to_string(),
            "not json".to_string(),
            json!({"level": "WARN", "event": "api.rejected", "n": 2}).to_string(),
            json!({"level": "INFO", "event": "api", "n": 3}).to_string(),
        ];
        fs::write(log_dir.join("run.log"), lines.join("\n") + "\n").unwrap();

        let all = read_log(run_id, 0, None, None);
        assert_eq!(all.as_array().unwrap().len(), 3);
        assert_eq!(all[0]["_line"], 0);
        assert_eq!(all[1]["_line"], 2);

        let warn = read_log(run_id, 0, Some("warn"), None);
        assert_eq!(warn.as_array().unwrap().len(), 1);
        assert_eq!(warn[0]["n"], 2);

        let tail = read_log(run_id, 0, None, Some(1));
        assert_eq!(tail.as_array().unwrap().len(), 1);
        assert_eq!(tail[0]["n"], 3);

        let since = read_log(run_id, 2, None, None);
        assert_eq!(since.as_array().unwrap().len(), 2);

        let missing = stop("no-such-run", 1.0);
        assert_eq!(missing["ok"], false);
        assert_eq!(missing["error"], "E_NOT_FOUND");
        let _ = fs::remove_dir_all(&dir);
    }
}
