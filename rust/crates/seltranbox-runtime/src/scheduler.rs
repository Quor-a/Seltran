//! SeltranBox 定时调度 —— `seltranbox/runtime/scheduler.py` 的 Rust 移植。
//!
//! 持久化在 `<work_dir>/schedules.json`（与 registry 同根目录）。支持：
//!   once     指定 ISO 时间跑一次，触发后自动禁用
//!   daily    每天本地时间 HH:MM
//!   interval 每 N 秒

use crate::registry;
use crate::util;
use chrono::{
    DateTime, Duration, FixedOffset, Local, NaiveDate, NaiveDateTime, SecondsFormat, TimeZone,
    Timelike,
};
use rand_core::RngCore;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::PathBuf;
use std::time::Duration as StdDuration;

fn schedule_file() -> PathBuf {
    registry::work_dir().join("schedules.json")
}

fn iso_local(dt: &DateTime<Local>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, false)
}

fn iso_fixed(dt: &DateTime<FixedOffset>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, false)
}

fn local_offset_datetime(nd: NaiveDateTime) -> Option<DateTime<FixedOffset>> {
    let dt = Local
        .from_local_datetime(&nd)
        .earliest()
        .or_else(|| Local.from_local_datetime(&nd).latest())?;
    Some(dt.fixed_offset())
}

/// 对应 Python `_parse_iso`：带时区的保留原偏移，无时区的按本地时区解释。
fn parse_iso(s: &str) -> Option<DateTime<FixedOffset>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d);
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%z",
    ] {
        if let Ok(d) = DateTime::parse_from_str(s, fmt) {
            return Some(d);
        }
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(nd) = NaiveDateTime::parse_from_str(s, fmt) {
            return local_offset_datetime(nd);
        }
    }
    if let Some(nd) = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
    {
        return local_offset_datetime(nd);
    }
    None
}

fn to_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| s.trim().parse::<f64>().ok().map(|f| f as i64)),
        Value::Bool(b) => Some(if *b { 1 } else { 0 }),
        _ => None,
    }
}

/// 返回下一次触发时间的 ISO 字符串；无法计算返回 `None`。
pub fn compute_next(item: &Value, after: Option<DateTime<Local>>) -> Option<String> {
    let now = after.unwrap_or_else(Local::now);
    let typ = item.get("type").and_then(|v| v.as_str())?;
    match typ {
        "interval" => {
            let raw = match item.get("every") {
                Some(v) if util::truthy(v) => to_i64(v).unwrap_or(60),
                _ => 60,
            };
            let every = raw.max(1);
            let next = now + Duration::seconds(every);
            Some(iso_local(&next))
        }
        "daily" => {
            let at = match item.get("at") {
                Some(v) if util::truthy(v) => match v.as_str() {
                    Some(s) => s.to_string(),
                    None => return None,
                },
                _ => "09:00".to_string(),
            };
            let mut parts = at.split(':');
            let hh: u32 = parts.next()?.trim().parse().ok()?;
            let mm: u32 = parts.next()?.trim().parse().ok()?;
            let cand = now
                .with_hour(hh)?
                .with_minute(mm)?
                .with_second(0)?
                .with_nanosecond(0)?;
            let cand = if cand <= now {
                cand + Duration::days(1)
            } else {
                cand
            };
            Some(iso_local(&cand))
        }
        "once" => {
            let at = match item.get("at") {
                Some(v) if util::truthy(v) => match v.as_str() {
                    Some(s) => s.to_string(),
                    None => return None,
                },
                _ => String::new(),
            };
            let d = parse_iso(&at)?;
            if d.with_timezone(&Local) > now {
                Some(iso_fixed(&d))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn load() -> Vec<Value> {
    let p = schedule_file();
    if !p.is_file() {
        return Vec::new();
    }
    match fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    {
        Some(Value::Array(a)) => a,
        _ => Vec::new(),
    }
}

fn save(items: &[Value]) {
    let _ = util::write_json(schedule_file(), &Value::Array(items.to_vec()));
}

fn normalize_path(p: &std::path::Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // 绝对路径前缀不可弹出；普通段弹出最后一段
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

/// Python `os.path.abspath` 近似（词法规范化，不解析符号链接）。
fn abs_path(p: &str) -> String {
    let path = std::path::Path::new(p);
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

/// Python `os.path.basename` 近似。
fn basename(p: &str) -> String {
    if cfg!(windows) {
        p.rsplit(['/', '\\']).next().unwrap_or("").to_string()
    } else {
        p.rsplit('/').next().unwrap_or("").to_string()
    }
}

fn new_id() -> String {
    let mut b = [0u8; 4];
    let mut rng = rand_core::OsRng;
    rng.fill_bytes(&mut b);
    hex::encode(b)
}

fn error_value(code: &str, msg: &str) -> Value {
    json!({"ok": false, "error": {"code": code, "message": msg}})
}

/// 新增调度项。错误（Python 抛 `ValueError` 的场景）返回
/// `{"ok":false,"error":{"code":"E_BAD_ARGS","message":...}}`。
pub fn add(
    package: &str,
    typ: &str,
    at: Option<&str>,
    every: Option<i64>,
    config: Option<&str>,
) -> Value {
    if !matches!(typ, "once" | "daily" | "interval") {
        return error_value(
            "E_BAD_ARGS",
            "schedule.type 必须是 once / daily / interval",
        );
    }
    let at_missing = at.map(|s| s.is_empty()).unwrap_or(true);
    if typ == "once" && at_missing {
        return error_value("E_BAD_ARGS", "once 需要 --at（ISO 时间）");
    }
    let at_final: Option<String> = match typ {
        "daily" => Some(if at_missing {
            "09:00".to_string()
        } else {
            at.unwrap_or("09:00").to_string()
        }),
        "once" => Some(at.unwrap_or("").to_string()),
        _ => at.map(|s| s.to_string()),
    };
    let every_final: Option<i64> = if typ == "interval" && every.unwrap_or(0) == 0 {
        Some(60)
    } else {
        every
    };
    let config_final: Option<String> = config
        .filter(|s| !s.is_empty())
        .map(abs_path);

    let now = Local::now();
    let mut item = Map::new();
    item.insert("id".to_string(), Value::String(new_id()));
    item.insert("package".to_string(), Value::String(abs_path(package)));
    item.insert("name".to_string(), Value::String(basename(package)));
    item.insert("type".to_string(), Value::String(typ.to_string()));
    item.insert(
        "at".to_string(),
        at_final.map(Value::String).unwrap_or(Value::Null),
    );
    item.insert(
        "every".to_string(),
        every_final.map(|n| json!(n)).unwrap_or(Value::Null),
    );
    item.insert(
        "config".to_string(),
        config_final.map(Value::String).unwrap_or(Value::Null),
    );
    item.insert("key".to_string(), Value::Null);
    item.insert("pubkey".to_string(), Value::Null);
    item.insert("allowNet".to_string(), Value::Bool(false));
    item.insert("allowShell".to_string(), Value::Bool(false));
    item.insert("enabled".to_string(), Value::Bool(true));
    item.insert("createdAt".to_string(), Value::String(iso_local(&now)));
    item.insert("lastRun".to_string(), Value::Null);
    item.insert("runCount".to_string(), json!(0));

    let probe = Value::Object(item.clone());
    let next_run = compute_next(&probe, None);
    if next_run.is_none() {
        return error_value("E_BAD_ARGS", "once 的 --at 必须是未来时间");
    }
    item.insert("nextRun".to_string(), Value::String(next_run.unwrap_or_default()));
    let item_val = Value::Object(item);
    let mut items = load();
    items.push(item_val.clone());
    save(&items);
    item_val
}

/// 列出全部调度项。
pub fn list_schedules() -> Vec<Value> {
    load()
}

/// 删除调度项，返回是否删除。
pub fn remove(sid: &str) -> bool {
    let items = load();
    let before = items.len();
    let left: Vec<Value> = items
        .into_iter()
        .filter(|x| x.get("id").and_then(|v| v.as_str()) != Some(sid))
        .collect();
    if left.len() == before {
        return false;
    }
    save(&left);
    true
}

/// 启用/禁用调度项，返回是否找到。
pub fn enable(sid: &str, on: bool) -> bool {
    let mut items = load();
    for x in items.iter_mut() {
        if x.get("id").and_then(|v| v.as_str()) != Some(sid) {
            continue;
        }
        let needs_next = on
            && !x
                .get("nextRun")
                .map(util::truthy)
                .unwrap_or(false);
        let computed = if needs_next { compute_next(x, None) } else { None };
        if let Some(obj) = x.as_object_mut() {
            obj.insert("enabled".to_string(), Value::Bool(on));
            if needs_next {
                obj.insert(
                    "nextRun".to_string(),
                    computed.map(Value::String).unwrap_or(Value::Null),
                );
            }
        }
        save(&items);
        return true;
    }
    false
}

/// 轮询守护：到点调用 `fire_fn(item)`（传入更新后的快照），`max_rounds`
/// 用于测试（跑满 N 轮后返回）；`None` 时与 Python 一样持续循环。
pub fn daemon(
    tick: f64,
    max_rounds: Option<i64>,
    fire_fn: &mut dyn FnMut(&Value) -> Value,
) {
    let mut rounds: i64 = 0;
    loop {
        if let Some(m) = max_rounds {
            if rounds >= m {
                break;
            }
        }
        rounds += 1;
        let now = Local::now();
        let now_str = iso_local(&now);
        let mut items = load();
        let mut changed = false;
        for item in items.iter_mut() {
            if !item
                .get("enabled")
                .map(util::truthy)
                .unwrap_or(false)
            {
                continue;
            }
            let next_str = match item.get("nextRun") {
                Some(v) if util::truthy(v) => match v.as_str() {
                    Some(s) => s.to_string(),
                    None => continue,
                },
                _ => continue,
            };
            let nxt = match parse_iso(&next_str) {
                Some(d) => d,
                None => continue,
            };
            if nxt.with_timezone(&Local) > now {
                continue;
            }
            if let Some(obj) = item.as_object_mut() {
                obj.insert("lastRun".to_string(), Value::String(now_str.clone()));
                let rc = obj.get("runCount").and_then(to_i64).unwrap_or(0);
                obj.insert("runCount".to_string(), json!(rc + 1));
            }
            let typ = item
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if typ == "once" {
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("enabled".to_string(), Value::Bool(false));
                    obj.insert("nextRun".to_string(), Value::Null);
                }
            } else {
                let next = compute_next(item, Some(now));
                if let Some(obj) = item.as_object_mut() {
                    obj.insert(
                        "nextRun".to_string(),
                        next.map(Value::String).unwrap_or(Value::Null),
                    );
                }
            }
            changed = true;
            let snapshot = item.clone();
            let _ = fire_fn(&snapshot);
        }
        if changed {
            save(&items);
        }
        if let Some(m) = max_rounds {
            if rounds >= m {
                break;
            }
        }
        if tick > 0.0 && tick.is_finite() {
            std::thread::sleep(StdDuration::from_secs_f64(tick));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fixed_after() -> DateTime<Local> {
        Local
            .with_ymd_and_hms(2026, 1, 1, 10, 0, 0)
            .single()
            .expect("valid local datetime")
    }

    #[test]
    fn compute_next_once_daily_interval() {
        let after = fixed_after();

        // interval
        let item = json!({"type": "interval", "every": 90});
        let got = compute_next(&item, Some(after)).unwrap();
        let expect = iso_local(&(after + Duration::seconds(90)));
        assert_eq!(got, expect);
        let parsed = DateTime::parse_from_rfc3339(&got).unwrap();
        assert_eq!(parsed.timestamp(), after.timestamp() + 90);
        // every=0 → 默认 60；every<1 → 夹到 1
        let def = compute_next(&json!({"type": "interval", "every": 0}), Some(after)).unwrap();
        assert_eq!(
            DateTime::parse_from_rfc3339(&def).unwrap().timestamp(),
            after.timestamp() + 60
        );
        let min = compute_next(&json!({"type": "interval", "every": -5}), Some(after)).unwrap();
        assert_eq!(
            DateTime::parse_from_rfc3339(&min).unwrap().timestamp(),
            after.timestamp() + 1
        );

        // daily：今天的 09:00 已过 → 明天 09:00
        let d1 = compute_next(&json!({"type": "daily", "at": "09:00"}), Some(after)).unwrap();
        let p1 = DateTime::parse_from_rfc3339(&d1).unwrap();
        assert_eq!(p1.date_naive(), NaiveDate::from_ymd_opt(2026, 1, 2).unwrap());
        assert_eq!((p1.hour(), p1.minute(), p1.second()), (9, 0, 0));
        // 默认 at 09:00
        let d0 = compute_next(&json!({"type": "daily"}), Some(after)).unwrap();
        assert_eq!(d0, d1);
        // 11:30 尚未到 → 今天 11:30
        let d2 = compute_next(&json!({"type": "daily", "at": "11:30"}), Some(after)).unwrap();
        let p2 = DateTime::parse_from_rfc3339(&d2).unwrap();
        assert_eq!(p2.date_naive(), NaiveDate::from_ymd_opt(2026, 1, 1).unwrap());
        assert_eq!((p2.hour(), p2.minute(), p2.second()), (11, 30, 0));

        // once：未来时间返回原 ISO；过去时间 None
        let future = after + Duration::hours(2);
        let future_s = iso_local(&future);
        let o1 = compute_next(&json!({"type": "once", "at": future_s}), Some(after));
        assert_eq!(o1, Some(future_s.clone()));
        let parsed_f = DateTime::parse_from_rfc3339(&future_s).unwrap();
        assert_eq!(
            DateTime::parse_from_rfc3339(&o1.unwrap()).unwrap().timestamp(),
            parsed_f.timestamp()
        );
        let past_s = iso_local(&(after - Duration::hours(2)));
        assert_eq!(
            compute_next(&json!({"type": "once", "at": past_s}), Some(after)),
            None
        );
        assert_eq!(
            compute_next(&json!({"type": "once", "at": ""}), Some(after)),
            None
        );
        assert_eq!(compute_next(&json!({"type": "unknown"}), Some(after)), None);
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

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "sb-sched-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            n
        ));
        let _ = fs::create_dir_all(&d);
        d
    }

    #[test]
    fn add_list_enable_remove_persist() {
        let _g = crate::registry::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tmp_dir("crud");
        let _env = EnvGuard::set(&dir);

        let bad = add("pkg.sbox", "weekly", None, None, None);
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["error"]["code"], "E_BAD_ARGS");

        let past = iso_local(&(Local::now() - Duration::hours(1)));
        let bad_once = add("pkg.sbox", "once", Some(&past), None, None);
        assert_eq!(bad_once["ok"], false);
        assert_eq!(bad_once["error"]["code"], "E_BAD_ARGS");

        let item = add("/tmp/demo/package.sbox", "interval", None, Some(30), None);
        assert_eq!(item["type"], "interval");
        assert_eq!(item["every"], 30);
        assert_eq!(item["enabled"], true);
        assert_eq!(item["runCount"], 0);
        assert_eq!(item["name"], "package.sbox");
        assert_eq!(item["allowNet"], false);
        assert!(item["nextRun"].is_string());
        let sid = item["id"].as_str().unwrap().to_string();
        assert_eq!(sid.len(), 8);

        let listed = list_schedules();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["id"], sid);
        assert!(dir.join("schedules.json").is_file());

        assert!(enable(&sid, false));
        let off = &list_schedules()[0];
        assert_eq!(off["enabled"], false);
        assert!(enable(&sid, true));
        let on = &list_schedules()[0];
        assert_eq!(on["enabled"], true);
        assert!(on["nextRun"].is_string());
        assert!(!enable("nope", true));

        assert!(remove(&sid));
        assert!(!remove(&sid));
        assert!(list_schedules().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_fires_due_and_reschedules() {
        let _g = crate::registry::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tmp_dir("daemon");
        let _env = EnvGuard::set(&dir);

        let item = add("/tmp/demo/pkg.sbox", "interval", None, Some(3600), None);
        let sid = item["id"].as_str().unwrap().to_string();
        // 手动把 nextRun 改成过去，制造到点
        let mut items = list_schedules();
        if let Some(obj) = items[0].as_object_mut() {
            obj.insert(
                "nextRun".to_string(),
                Value::String(iso_local(&(Local::now() - Duration::seconds(5)))),
            );
        }
        util::write_json(schedule_file(), &Value::Array(items)).unwrap();

        let mut fired = Vec::new();
        daemon(0.0, Some(1), &mut |it| {
            fired.push(it["id"].as_str().unwrap_or("").to_string());
            json!({"ok": true})
        });
        assert_eq!(fired, vec![sid.clone()]);

        let after = list_schedules();
        assert_eq!(after[0]["runCount"], 1);
        assert!(after[0]["lastRun"].is_string());
        let nxt = after[0]["nextRun"].as_str().unwrap();
        let p = DateTime::parse_from_rfc3339(nxt).unwrap();
        assert!(p.with_timezone(&Local) > Local::now());
        let _ = fs::remove_dir_all(&dir);
    }
}
