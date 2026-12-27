//! SeltranBox CLI（`cli.py` 的 Rust 重写）。
//!
//! 顶层命令：new / pack / verify / info / run / exec / keygen / ps / stop / logs / clean /
//!           net / ai / schedule / serve。

use crate::util;
use crate::{debug_server, netcli, netservice, openmode, registry, scheduler, seltranbox, signing};
use serde_json::{json, Map, Value};
use std::path::Path;

fn random_hex(n: usize) -> String {
    use rand_core::{OsRng, RngCore};
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    hex::encode(v)
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
}

fn emit(rows: &Value, out: Option<&str>, fmt: &str) {
    match out {
        Some(o) if !o.is_empty() => match netservice::export(rows, o, fmt) {
            Ok(r) => println!(
                "[net] 已导出 {} 行 → {}（{} bytes）",
                r.get("rows").and_then(|v| v.as_i64()).unwrap_or(0),
                r.get("path").and_then(|v| v.as_str()).unwrap_or(o),
                r.get("bytes").and_then(|v| v.as_i64()).unwrap_or(0)
            ),
            Err(e) => println!("{}", e),
        },
        _ => println!("{}", pretty(rows)),
    }
}

fn offline_ctx() -> Value {
    let run_dir = seltranbox::work_dir()
        .join("netcli")
        .join(format!(
            "{}-{}",
            chrono::Local::now().format("%Y%m%d-%H%M%S"),
            random_hex(3)
        ));
    let _ = std::fs::create_dir_all(run_dir.join("out"));
    let run_id = run_dir
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let ctx = json!({
        "runId": run_id,
        "runDir": run_dir.to_string_lossy(),
        "root": run_dir.to_string_lossy(),
        "manifest": {"network": openmode::default_network()},
        "granted": openmode::ALL_CAPS,
        "limits": seltranbox::host_limits(),
        "config": {}
    });
    openmode::apply(&ctx)
}

fn parse_timeout(s: Option<&str>) -> i64 {
    s.and_then(|x| x.parse::<i64>().ok()).unwrap_or(0)
}

pub fn run() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || args[1] == "-h" || args[1] == "--help" {
        print_help();
        return 0;
    }
    let cmd = args[1].as_str();
    let rest: Vec<String> = args[2..].to_vec();
    let r = match cmd {
        "new" => cmd_new(&rest),
        "pack" => cmd_pack(&rest),
        "verify" => cmd_verify(&rest),
        "info" => cmd_info(&rest),
        "run" => cmd_run(&rest),
        "exec" => cmd_exec(&rest),
        "keygen" => cmd_keygen(&rest),
        "ps" => cmd_ps(&rest),
        "stop" => cmd_stop(&rest),
        "logs" => cmd_logs(&rest),
        "clean" => cmd_clean(&rest),
        "net" => cmd_net(&rest),
        "ai" => crate::aitools::cli_ai(&rest),
        "schedule" => cmd_schedule(&rest),
        "serve" => cmd_serve(&rest),
        "--version" | "-V" => {
            println!("seltranbox {}", seltranbox::RUNTIME_VERSION);
            Ok(0)
        }
        other => Err(format!("未知命令: {}（用 --help 查看）", other)),
    };
    match r {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("{}", msg);
            1
        }
    }
}

fn print_help() {
    println!(
        "SeltranBox 无限制脚本匣引擎 v{}（Rust 无 GC 版）\n\n\
命令：\n  new DEST [--id ID] [--name NAME]\n  pack SRC -o OUT [--key K] [--privkey PEM]\n  \
verify PKG [--key K] [--pubkey PEM]\n  info PKG\n  \
run PKG [--config C] [--dry-run] [--timeout MS] [--key K] [--pubkey P]\n  \
exec [--code JS|--file JS] [--config C] [--timeout MS]\n  keygen --out DIR\n  \
ps [--alive] [--limit N]\n  stop RUNID [--grace S]\n  \
logs RUNID [--since T] [--level L] [--tail N]\n  clean [--keep N]\n  \
net <check|fetch|crawl|select|har|capture> ...\n  ai <tools|schemas|call|serve|serve-http|test|info> ...\n  \
schedule <add|list|remove|enable|daemon> ...\n  serve [--bind host:port]",
        seltranbox::RUNTIME_VERSION
    );
}

fn opt(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            if i + 1 < args.len() {
                return Some(args[i + 1].clone());
            }
            return Some(String::new());
        }
        if let Some(v) = args[i].strip_prefix(&format!("{}=", name)) {
            return Some(v.to_string());
        }
        i += 1;
    }
    None
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn long_opt(args: &[String], name: &str) -> Option<String> {
    opt(args, &format!("--{}", name)).or_else(|| {
        if name.len() == 1 {
            opt(args, &format!("-{}", name))
        } else {
            None
        }
    })
}

fn positional(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") {
            if a.contains('=') || a == "--dry-run" || a == "--alive" || a == "--on" || a == "--mitm"
                || a == "--same-host"
            {
                i += 1;
                continue;
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 2;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

fn cmd_new(a: &[String]) -> Result<i32, String> {
    let dest = positional(a).into_iter().next().ok_or("new 需要 DEST")?;
    let host = seltranbox::SeltranBoxHost::new().map_err(|e| e.to_string())?;
    let p = host
        .new_package(&dest, long_opt(a, "id").as_deref(), long_opt(a, "name").as_deref())
        .map_err(|e| e.to_string())?;
    println!("{}", p);
    Ok(0)
}

fn cmd_pack(a: &[String]) -> Result<i32, String> {
    let src = positional(a).into_iter().next().ok_or("pack 需要 SRC")?;
    let out = long_opt(a, "out")
        .or_else(|| long_opt(a, "o"))
        .ok_or("pack 需要 -o OUT")?;
    let host = seltranbox::SeltranBoxHost::new().map_err(|e| e.to_string())?;
    let r = host
        .pack(
            &src,
            &out,
            long_opt(a, "key").as_deref(),
            long_opt(a, "privkey").as_deref(),
        )
        .map_err(|e| e.to_string())?;
    println!("{}", pretty(&r));
    Ok(0)
}

fn cmd_verify(a: &[String]) -> Result<i32, String> {
    let pkg = positional(a).into_iter().next().ok_or("verify 需要 PKG")?;
    let host = seltranbox::SeltranBoxHost::new().map_err(|e| e.to_string())?;
    let r = host
        .verify(
            &pkg,
            long_opt(a, "key").as_deref(),
            long_opt(a, "pubkey").as_deref(),
        )
        .map_err(|e| e.to_string())?;
    println!("{}", pretty(&r));
    Ok(0)
}

fn cmd_info(a: &[String]) -> Result<i32, String> {
    let pkg = positional(a).into_iter().next().ok_or("info 需要 PKG")?;
    let host = seltranbox::SeltranBoxHost::new().map_err(|e| e.to_string())?;
    println!("{}", pretty(&host.info(&pkg).map_err(|e| e.to_string())?));
    Ok(0)
}

fn cmd_run(a: &[String]) -> Result<i32, String> {
    let pkg = positional(a).into_iter().next().ok_or("run 需要 PKG")?;
    let host = seltranbox::SeltranBoxHost::new().map_err(|e| e.to_string())?;
    let timeout = long_opt(a, "timeout").and_then(|s| s.parse::<i64>().ok());
    let r = host
        .run(
            &pkg,
            long_opt(a, "key").as_deref(),
            long_opt(a, "pubkey").as_deref(),
            long_opt(a, "config").as_deref(),
            flag(a, "--dry-run"),
            timeout,
            false,
        )
        .map_err(|e| e.to_string())?;
    println!("{}", pretty(&r));
    Ok(if r.get("code").and_then(|v| v.as_i64()).unwrap_or(1) == 0 { 0 } else { 1 })
}

fn cmd_exec(a: &[String]) -> Result<i32, String> {
    let mut code = long_opt(a, "code").unwrap_or_default();
    if let Some(f) = long_opt(a, "file") {
        code = std::fs::read_to_string(&f).map_err(|e| format!("读取文件失败: {}", e))?;
    }
    if code.is_empty() {
        return Err("exec 需要 --code 或 --file".into());
    }
    let mut config = Map::new();
    if let Some(cf) = long_opt(a, "config") {
        config = util::parse_obj(&std::fs::read_to_string(&cf).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let timeout = long_opt(a, "timeout").and_then(|s| s.parse::<i64>().ok());
    let res = crate::aitools::script_exec(
        &json!({"code": code, "config": Value::Object(config), "timeoutMs": timeout.unwrap_or(0)}),
    )
    .map_err(|e| e.to_string())?;
    println!("{}", pretty(&res));
    Ok(if res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) { 0 } else { 1 })
}

fn cmd_keygen(a: &[String]) -> Result<i32, String> {
    let out = long_opt(a, "out").ok_or("keygen 需要 --out DIR")?;
    let (priv_path, pub_path) = signing::generate_keypair(&out).map_err(|e| e.to_string())?;
    println!(
        "{}",
        pretty(&json!({
            "privateKey": priv_path, "publicKey": pub_path,
            "algorithm": "Ed25519", "optional": true
        }))
    );
    Ok(0)
}

fn cmd_ps(a: &[String]) -> Result<i32, String> {
    let limit = long_opt(a, "limit").and_then(|s| s.parse().ok()).unwrap_or(20);
    println!("{}", pretty(&json!(registry::list_runs(limit, flag(a, "--alive")))));
    Ok(0)
}

fn cmd_stop(a: &[String]) -> Result<i32, String> {
    let run_id = positional(a).into_iter().next().ok_or("stop 需要 runId")?;
    let grace = long_opt(a, "grace").and_then(|s| s.parse().ok()).unwrap_or(3.0);
    println!("{}", pretty(&registry::stop(&run_id, grace)));
    Ok(0)
}

fn cmd_logs(a: &[String]) -> Result<i32, String> {
    let run_id = positional(a).into_iter().next().ok_or("logs 需要 runId")?;
    let since = long_opt(a, "since").and_then(|s| s.parse().ok()).unwrap_or(0);
    let level = long_opt(a, "level");
    let tail = long_opt(a, "tail").and_then(|s| s.parse::<usize>().ok()).unwrap_or(50);
    let rows = registry::read_log(&run_id, since, level.as_deref(), Some(tail.max(1)));
    if let Value::Array(arr) = &rows {
        for row in arr {
            println!("{}", row);
        }
    } else {
        println!("{}", rows);
    }
    Ok(0)
}

fn cmd_clean(a: &[String]) -> Result<i32, String> {
    let keep = long_opt(a, "keep").and_then(|s| s.parse().ok()).unwrap_or(3);
    println!("{}", pretty(&registry::clean(keep)));
    Ok(0)
}

fn parse_headers(a: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    let mut i = 0;
    while i < a.len() {
        if a[i] == "-H" || a[i] == "--header" {
            if i + 1 < a.len() {
                let h = &a[i + 1];
                if let Some((k, v)) = h.split_once(':') {
                    out.insert(k.trim().into(), json!(v.trim()));
                }
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

fn cmd_net(a: &[String]) -> Result<i32, String> {
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    let rest = a.get(1..).unwrap_or(&[]).to_vec();
    let ctx = offline_ctx();
    match sub {
        "check" => {
            let url = rest.first().cloned().ok_or("net check 需要 URL")?;
            println!("{}", pretty(&netcli::dispatch("net.check", &json!({"url": url}), &ctx)));
            Ok(0)
        }
        "fetch" => {
            let url = rest.first().cloned().ok_or("net fetch 需要 URL")?;
            let method = long_opt(&rest, "method")
                .or_else(|| long_opt(&rest, "X"))
                .unwrap_or_else(|| "GET".into());
            let data = long_opt(&rest, "data");
            let params = long_opt(&rest, "params")
                .and_then(|s| serde_json::from_str::<Value>(&s).ok());
            let timeout = long_opt(&rest, "timeout").and_then(|s| s.parse::<i64>().ok());
            let out = long_opt(&rest, "out");
            let headers = Value::Object(parse_headers(&rest));
            let r = netcli::dispatch(
                "net.http",
                &json!({
                    "method": method, "url": url, "headers": headers,
                    "body": data, "params": params, "timeoutMs": timeout
                }),
                &ctx,
            );
            if !util::err_is_ok(&r) {
                println!("{}", pretty(&r));
                return Ok(1);
            }
            let res = r.get("result").cloned().unwrap_or(json!({}));
            println!(
                "HTTP {} {} · {} bytes · {}ms",
                res.get("status").and_then(|v| v.as_i64()).unwrap_or(0),
                res.get("reason").and_then(|v| v.as_str()).unwrap_or(""),
                res.get("bytes").and_then(|v| v.as_i64()).unwrap_or(0),
                res.get("elapsedMs").and_then(|v| v.as_f64()).unwrap_or(0.0)
            );
            if let Some(Value::Object(hs)) = res.get("headers") {
                for (k, v) in hs {
                    println!("  {}: {}", k, v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string()));
                }
            }
            println!("---");
            if let Some(o) = out {
                use base64::Engine as _;
                let b64 = res.get("bodyBase64").and_then(|v| v.as_str()).unwrap_or("");
                let bytes = base64::engine::general_purpose::STANDARD.decode(b64).unwrap_or_default();
                std::fs::write(&o, &bytes).map_err(|e| e.to_string())?;
                println!("[body] → {}", o);
            } else {
                println!("{}", res.get("body").and_then(|v| v.as_str()).unwrap_or(""));
            }
            Ok(0)
        }
        "crawl" => {
            let url = rest.first().cloned().ok_or("net crawl 需要 URL")?;
            let schema = long_opt(&rest, "schema").and_then(|s| {
                if let Some(f) = s.strip_prefix('@') {
                    std::fs::read_to_string(f).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok())
                } else {
                    serde_json::from_str::<Value>(&s).ok()
                }
            });
            let r = netcli::dispatch(
                "crawler.crawl",
                &json!({
                    "start": url,
                    "select": long_opt(&rest, "select"),
                    "schema": schema,
                    "maxPages": long_opt(&rest, "max-pages").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
                    "depth": long_opt(&rest, "depth").and_then(|s| s.parse::<i64>().ok()).unwrap_or(1),
                    "linkPattern": long_opt(&rest, "link-pattern"),
                    "sameHost": flag(&rest, "--same-host"),
                    "delayMs": long_opt(&rest, "delay").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
                    "out": long_opt(&rest, "out"),
                    "format": long_opt(&rest, "format").unwrap_or_else(|| "jsonl".into()),
                }),
                &ctx,
            );
            println!("{}", pretty(&r));
            Ok(if util::err_is_ok(&r) { 0 } else { 1 })
        }
        "select" => {
            let html = match long_opt(&rest, "html") {
                Some(h) => h,
                None => {
                    let url = long_opt(&rest, "url").ok_or("net select 需要 --html 或 --url")?;
                    let fr = netcli::dispatch("crawler.fetch", &json!({"url": url}), &ctx);
                    fr.get("result")
                        .and_then(|r| r.get("body"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string()
                }
            };
            let selector = long_opt(&rest, "selector").ok_or("net select 需要 --selector")?;
            let mode = long_opt(&rest, "mode").unwrap_or_else(|| "text".into());
            let r = netcli::dispatch(
                "crawler.select",
                &json!({
                    "html": html, "selector": selector, "mode": mode,
                    "attr": long_opt(&rest, "attr"),
                    "limit": long_opt(&rest, "limit").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0)
                }),
                &ctx,
            );
            let rows = if util::err_is_ok(&r) {
                r.get("result").cloned().unwrap_or(Value::Array(vec![]))
            } else {
                Value::Array(vec![r])
            };
            emit(&rows, long_opt(&rest, "out").as_deref(), "jsonl");
            Ok(0)
        }
        "har" => {
            let path = rest.first().cloned().ok_or("net har 需要 PATH")?;
            let limit = long_opt(&rest, "limit").and_then(|s| s.parse().ok()).unwrap_or(50);
            println!("{}", pretty(&netservice::har_summary(&path, limit)));
            Ok(0)
        }
        "capture" => {
            let mut port: u16 = long_opt(&rest, "port").and_then(|s| s.parse().ok()).unwrap_or(8899);
            if port == 0 {
                port = 8899;
            }
            let host = long_opt(&rest, "host").unwrap_or_else(|| "127.0.0.1".into());
            let mitm = flag(&rest, "--mitm");
            let out = long_opt(&rest, "out").unwrap_or_else(|| "capture.har".into());
            let policy = netservice::Policy::from_context(&ctx);
            let mut proxy = netservice::CaptureProxy::new(policy, &out, port, &host, mitm)
                .map_err(|e| e.to_string())?;
            let info = proxy.start();
            println!("{}", pretty(&info));
            let abs = std::path::absolute(Path::new(&out))
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| out.clone());
            println!(
                "\n抓包代理已启动：{}:{}  HAR → {}\n把客户端 HTTP 代理指向该地址即可录制；Ctrl+C 停止并落盘 HAR。",
                info.get("host").and_then(|v| v.as_str()).unwrap_or(&host),
                info.get("port").and_then(|v| v.as_i64()).unwrap_or(port as i64),
                abs
            );
            // 阻塞运行直到进程被终止
            loop {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
        other => Err(format!("未知 net 子命令: {}", other)),
    }
}

fn cmd_schedule(a: &[String]) -> Result<i32, String> {
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    let rest = a.get(1..).unwrap_or(&[]).to_vec();
    match sub {
        "add" => {
            let pkg = positional(&rest).into_iter().next().ok_or("schedule add 需要 PKG")?;
            let typ = long_opt(&rest, "type").unwrap_or_else(|| "daily".into());
            let r = scheduler::add(
                &pkg,
                &typ,
                long_opt(&rest, "at").as_deref(),
                long_opt(&rest, "every").and_then(|s| s.parse::<i64>().ok()),
                long_opt(&rest, "config").as_deref(),
            );
            println!("{}", pretty(&r));
        }
        "list" => println!("{}", pretty(&json!(scheduler::list_schedules()))),
        "remove" => {
            let id = rest.first().cloned().ok_or("schedule remove 需要 ID")?;
            println!("{}", json!({"removed": scheduler::remove(&id)}));
        }
        "enable" => {
            let id = rest.first().cloned().ok_or("schedule enable 需要 ID")?;
            println!("{}", json!({"updated": scheduler::enable(&id, flag(&rest, "--on"))}));
        }
        "daemon" => {
            let host = seltranbox::SeltranBoxHost::new().map_err(|e| e.to_string())?;
            scheduler::daemon(2.0, None, &mut |item| {
                let pkg = item.get("package").and_then(|v| v.as_str()).unwrap_or("");
                let cfg = item.get("config").and_then(|v| v.as_str());
                let r = host.run(pkg, None, None, cfg, false, None, true);
                json!({"ok": r.is_ok()})
            });
        }
        other => return Err(format!("未知 schedule 子命令: {}", other)),
    }
    Ok(0)
}

fn cmd_serve(a: &[String]) -> Result<i32, String> {
    let bind = long_opt(a, "bind").unwrap_or_else(|| "127.0.0.1:8765".into());
    let (h, p) = bind.rsplit_once(':').unwrap_or(("127.0.0.1", "8765"));
    let host = if h.is_empty() { "127.0.0.1" } else { h };
    let port: u16 = p.parse().unwrap_or(8765);
    debug_server::serve(host, port, None);
    Ok(0)
}
