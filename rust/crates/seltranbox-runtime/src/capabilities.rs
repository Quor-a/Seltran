//! SeltranBox 扩展能力（`seltranbox/runtime/capabilities.py` 的 Rust 移植）：
//! shell.exec、net.ws、本地 CA（`CertAuthority`）与 `MitmSession` 接口。
//!
//! 说明：固定依赖中不含 TLS 服务端库，因此 `MitmSession` 在 TLS 终止处返回明确
//! 错误（`E_MITM_UNSUPPORTED`）并如实记录 HAR，不伪装解密成功；CA 证书链
//! （Ed25519 自签根 + 按 host 签发叶子）为纯 Rust 手写 X.509 DER 真实实现。

use crate::netservice::{now_utc_ms, HarRecorder, Policy};
use crate::util::{vstr, RtError, RtResult};
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tungstenite::client::IntoClientRequest;

fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

// --------------------------------------------------------------------------- //
// shell.exec
// --------------------------------------------------------------------------- //

/// 固定公开接口：返回 `{code, stdout, stderr, truncated, timedOut, durationMs, cwd, cmd}`。
/// 参数非法/启动失败返回 `Err(RtError)`（code = E_BAD_ARGS / E_SHELL）。
pub fn shell_exec(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: i64,
    env: Option<&serde_json::Value>,
    max_output: i64,
) -> crate::util::RtResult<serde_json::Value> {
    shell_exec_ext(cmd, cwd, timeout_ms, env, None, None, max_output)
}

/// 扩展版：额外支持 stdin 与自定义 shell（netcli 的 shell.exec op 使用）。
pub fn shell_exec_ext(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: i64,
    env: Option<&serde_json::Value>,
    stdin: Option<&str>,
    shell: Option<&str>,
    max_output: i64,
) -> RtResult<Value> {
    if cmd.trim().is_empty() {
        return Err(RtError::new("E_BAD_ARGS", "cmd 不能为空"));
    }
    let cwd_eff: String = match cwd {
        Some(c) if !c.is_empty() => c.to_string(),
        _ => std::env::current_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| ".".to_string()),
    };
    let mut command = match shell {
        Some(sh) => {
            let mut c = Command::new(sh);
            c.arg("-c").arg(cmd);
            c
        }
        None => {
            #[cfg(windows)]
            {
                let mut c = Command::new("cmd");
                c.arg("/C").arg(cmd);
                c
            }
            #[cfg(not(windows))]
            {
                let mut c = Command::new("sh");
                c.arg("-c").arg(cmd);
                c
            }
        }
    };
    command.current_dir(&cwd_eff);
    if let Some(serde_json::Value::Object(m)) = env {
        for (k, v) in m {
            command.env(k, vstr(v));
        }
    }
    command.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let t0 = Instant::now();
    let mut child = command.spawn().map_err(|e| {
        RtError::new(
            "E_SHELL",
            format!("OSError: {}", truncate_chars(&e.to_string(), 300)),
        )
    })?;

    if let Some(input) = stdin {
        if let Some(mut sin) = child.stdin.take() {
            let data = input.as_bytes().to_vec();
            std::thread::spawn(move || {
                let _ = sin.write_all(&data);
            });
        }
    }

    let (tx_out, rx_out) = std::sync::mpsc::channel::<Vec<u8>>();
    let (tx_err, rx_err) = std::sync::mpsc::channel::<Vec<u8>>();
    if let Some(mut out) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match out.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx_out.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
    if let Some(mut err) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match err.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx_err.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    let deadline: Option<Instant> = if timeout_ms > 0 {
        Instant::now().checked_add(Duration::from_millis(timeout_ms as u64))
    } else {
        None
    };
    let mut timed_out = false;
    let mut code: i64 = -1;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                code = status.code().map(|c| c as i64).unwrap_or(-1);
                break;
            }
            Ok(None) => {
                if let Some(d) = deadline {
                    if Instant::now() >= d {
                        let _ = child.kill();
                        timed_out = true;
                        if let Ok(status) = child.wait() {
                            if let Some(c) = status.code() {
                                code = c as i64;
                            }
                        }
                        if timed_out {
                            code = 124;
                        }
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RtError::new(
                    "E_SHELL",
                    format!("OSError: {}", truncate_chars(&e.to_string(), 300)),
                ));
            }
        }
    }

    // 收集输出（不无限等待可能被孙进程持有的管道）
    let mut out_bytes: Vec<u8> = Vec::new();
    let mut err_bytes: Vec<u8> = Vec::new();
    let collect = |rx: &std::sync::mpsc::Receiver<Vec<u8>>| -> Vec<u8> {
        let mut buf = Vec::new();
        loop {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(chunk) => buf.extend_from_slice(&chunk),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        buf
    };
    out_bytes.extend_from_slice(&collect(&rx_out));
    err_bytes.extend_from_slice(&collect(&rx_err));

    let normalize = |raw: Vec<u8>| -> String {
        let s = String::from_utf8_lossy(&raw).to_string();
        s.replace("\r\n", "\n").replace('\r', "\n")
    };
    let mut stdout = normalize(out_bytes);
    let mut stderr = normalize(err_bytes);
    if max_output > 0 {
        let n = max_output as usize;
        stdout = stdout.chars().take(n).collect();
        stderr = stderr.chars().take(n).collect();
    }
    let dur = t0.elapsed().as_millis() as i64;
    Ok(json!({
        "code": code,
        "stdout": stdout,
        "stderr": stderr,
        "truncated": false,
        "timedOut": timed_out,
        "durationMs": dur,
        "cwd": cwd_eff,
        "cmd": cmd,
    }))
}

// --------------------------------------------------------------------------- //
// net.ws
// --------------------------------------------------------------------------- //

/// 一次性 WebSocket 会话：连上 → 发若干条 → 收若干条 → 关闭。
#[allow(clippy::too_many_arguments)]
pub fn ws_exchange(
    url: &str,
    messages: &Value,
    receive: i64,
    timeout_ms: i64,
    headers: Option<&Value>,
    verify_ssl: bool,
    max_message: i64,
) -> RtResult<Value> {
    if !(url.starts_with("ws://") || url.starts_with("wss://")) {
        return Err(RtError::new("E_BAD_URL", "WebSocket 需要 ws:// 或 wss://"));
    }
    if url.starts_with("wss://") && !verify_ssl {
        // 固定依赖无 native-tls 直接依赖，无法构造跳过校验的 TlsConnector。
        return Err(RtError::new(
            "E_WEBSOCKET",
            "verifySsl=false 未实现：固定依赖缺少 native-tls 直接依赖，无法为 wss 构造跳过证书校验的连接器",
        ));
    }
    let t0 = Instant::now();
    let full_timeout: Option<Duration> = if timeout_ms <= 0 {
        None
    } else {
        let secs = ((timeout_ms as f64) / 1000.0).max(0.1);
        if secs > 86400.0 * 365.0 {
            None
        } else {
            Some(Duration::from_secs_f64(secs))
        }
    };
    let to_err = |e: String| {
        RtError::new(
            "E_WEBSOCKET",
            format!("Error: {}", truncate_chars(&e, 300)),
        )
    };

    let uri: tungstenite::http::Uri = url.parse().map_err(|e: tungstenite::http::uri::InvalidUri| {
        to_err(e.to_string())
    })?;
    let host = uri
        .host()
        .ok_or_else(|| to_err("No host name in WebSocket URL".to_string()))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = uri
        .port_u16()
        .unwrap_or(if url.starts_with("wss://") { 443 } else { 80 });
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| to_err(e.to_string()))?
        .collect();
    let mut stream: Option<TcpStream> = None;
    let mut last_err = String::new();
    for addr in addrs {
        let res = match full_timeout {
            Some(d) => TcpStream::connect_timeout(&addr, d),
            None => TcpStream::connect(addr),
        };
        match res {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let stream = match stream {
        Some(s) => s,
        None => return Err(to_err(last_err)),
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(full_timeout);
    let _ = stream.set_write_timeout(full_timeout);

    let mut req = url
        .into_client_request()
        .map_err(|e| to_err(e.to_string()))?;
    if let Some(Value::Object(hm)) = headers {
        for (k, v) in hm {
            let name = tungstenite::http::header::HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| to_err(e.to_string()))?;
            let val = tungstenite::http::header::HeaderValue::from_str(&vstr(v))
                .map_err(|e| to_err(e.to_string()))?;
            req.headers_mut().insert(name, val);
        }
    }

    let (mut ws, _resp) = tungstenite::client_tls_with_config(req, stream, None, None)
        .map_err(|e| to_err(format!("{:?}", e)))?;

    let mut sent: Vec<Value> = Vec::new();
    let mut received: Vec<Value> = Vec::new();
    let msg_list: Vec<Value> = match messages {
        Value::Array(a) => a.clone(),
        Value::Null => Vec::new(),
        other => vec![other.clone()],
    };
    let outcome: RtResult<()> = (|| {
        for m in &msg_list {
            let payload = match m {
                Value::String(s) => s.clone(),
                other => serde_json::to_string(other).unwrap_or_default(),
            };
            ws.send(tungstenite::Message::Text(payload.clone()))
                .map_err(|e| to_err(format!("SendError: {}", e)))?;
            sent.push(Value::String(payload));
        }
        let recv_n = receive.max(0);
        let max_chars = max_message.max(0) as usize;
        'outer: for _ in 0..recv_n {
            loop {
                match ws.read() {
                    Ok(tungstenite::Message::Text(s)) => {
                        let v = if max_chars > 0 {
                            truncate_chars(&s, max_chars)
                        } else {
                            s
                        };
                        received.push(Value::String(v));
                        break;
                    }
                    Ok(tungstenite::Message::Binary(b)) => {
                        let s = String::from_utf8_lossy(&b).to_string();
                        let v = if max_chars > 0 {
                            truncate_chars(&s, max_chars)
                        } else {
                            s
                        };
                        received.push(Value::String(v));
                        break;
                    }
                    Ok(tungstenite::Message::Ping(_))
                    | Ok(tungstenite::Message::Pong(_))
                    | Ok(tungstenite::Message::Frame(_)) => continue,
                    Ok(tungstenite::Message::Close(_)) => break 'outer,
                    Err(tungstenite::Error::Io(ref e))
                        if e.kind() == std::io::ErrorKind::TimedOut
                            || e.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        break 'outer;
                    }
                    Err(e) => return Err(to_err(e.to_string())),
                }
            }
        }
        Ok(())
    })();
    let _ = ws.close(None);
    outcome?;
    Ok(json!({
        "url": url,
        "connected": true,
        "sent": sent,
        "received": received,
        "count": received.len(),
        "closed": true,
        "durationMs": t0.elapsed().as_millis() as i64,
    }))
}

// --------------------------------------------------------------------------- //
// 轻量 DER / PEM 编码（手写 ASN.1，Ed25519 X.509）
// --------------------------------------------------------------------------- //

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.push((n & 0xff) as u8);
            n >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes);
        out
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut c = Vec::new();
    for i in items {
        c.extend_from_slice(i);
    }
    der_tlv(0x30, &c)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut c = Vec::new();
    for i in items {
        c.extend_from_slice(i);
    }
    der_tlv(0x31, &c)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}

fn der_int_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i + 1 < bytes.len() && bytes[i] == 0 {
        i += 1;
    }
    let mut b = bytes[i..].to_vec();
    if b.is_empty() {
        b.push(0);
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    der_tlv(0x02, &b)
}

fn der_utf8(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_utctime(dt: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    let s = dt.format("%y%m%d%H%M%SZ").to_string();
    der_tlv(0x17, s.as_bytes())
}

fn der_octet_string(b: &[u8]) -> Vec<u8> {
    der_tlv(0x04, b)
}

fn der_bit_string(b: &[u8]) -> Vec<u8> {
    let mut c = vec![0x00];
    c.extend_from_slice(b);
    der_tlv(0x03, &c)
}

fn der_alg_ed25519() -> Vec<u8> {
    // 30 05 06 03 2b 65 70
    der_seq(&[der_oid(&[0x2b, 0x65, 0x70])])
}

fn der_boolean_true() -> Vec<u8> {
    der_tlv(0x01, &[0xff])
}

const OID_CN: [u8; 3] = [0x55, 0x04, 0x03];
const OID_O: [u8; 3] = [0x55, 0x04, 0x0a];
const OID_BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1d, 0x13];
const OID_KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x0f];
const OID_SAN: [u8; 3] = [0x55, 0x1d, 0x11];
const OID_EKU: [u8; 3] = [0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn name_cn_o(cn: &str, org: Option<&str>) -> Vec<u8> {
    let mut rdns = vec![];
    rdns.push(der_set(&[der_seq(&[der_oid(&OID_CN), der_utf8(cn)])]));
    if let Some(o) = org {
        rdns.push(der_set(&[der_seq(&[der_oid(&OID_O), der_utf8(o)])]));
    }
    der_seq(&rdns)
}

fn spki_ed25519(pub_key: &[u8]) -> Vec<u8> {
    der_seq(&[der_alg_ed25519(), der_bit_string(pub_key)])
}

fn extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut items = vec![der_oid(oid)];
    if critical {
        items.push(der_boolean_true());
    }
    items.push(der_octet_string(value_der));
    der_seq(&items)
}

fn pkcs8_ed25519(seed: &[u8]) -> Vec<u8> {
    let inner = der_octet_string(seed);
    der_seq(&[
        der_int_bytes(&[0]),
        der_alg_ed25519(),
        der_octet_string(&inner),
    ])
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {}-----\n", label));
    out
}

fn pem_decode(pem: &str) -> RtResult<Vec<u8>> {
    let mut b64 = String::new();
    let mut in_block = false;
    for line in pem.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN") {
            in_block = true;
            continue;
        }
        if l.starts_with("-----END") {
            break;
        }
        if in_block {
            b64.push_str(l);
        }
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| RtError::new("E_PEM", format!("PEM 解码失败: {}", e)))
}

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        DerReader { data, pos: 0 }
    }
    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        if self.pos >= self.data.len() {
            return None;
        }
        let tag = self.data[self.pos];
        self.pos += 1;
        if self.pos >= self.data.len() {
            return None;
        }
        let b = self.data[self.pos];
        self.pos += 1;
        let len = if b & 0x80 == 0 {
            b as usize
        } else {
            let n = (b & 0x7f) as usize;
            if n == 0 || n > 4 || self.pos + n > self.data.len() {
                return None;
            }
            let mut l = 0usize;
            for _ in 0..n {
                l = (l << 8) | self.data[self.pos] as usize;
                self.pos += 1;
            }
            l
        };
        if self.pos + len > self.data.len() {
            return None;
        }
        let content = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Some((tag, content))
    }
}

fn bytes_to_decimal(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0];
    for &b in bytes {
        let mut carry = b as u32;
        for d in digits.iter_mut().rev() {
            let val = (*d as u32) * 256 + carry;
            *d = (val % 10) as u8;
            carry = val / 10;
        }
        while carry > 0 {
            digits.insert(0, (carry % 10) as u8);
            carry /= 10;
        }
    }
    let mut i = 0;
    while i + 1 < digits.len() && digits[i] == 0 {
        i += 1;
    }
    digits[i..]
        .iter()
        .map(|d| (b'0' + *d) as char)
        .collect()
}

fn parse_cert_serial(cert_der: &[u8]) -> Option<String> {
    let mut r = DerReader::new(cert_der);
    let (tag, outer) = r.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut inner = DerReader::new(outer);
    let (ttag, tbs) = inner.read_tlv()?;
    if ttag != 0x30 {
        return None;
    }
    let mut t = DerReader::new(tbs);
    let (vtag, _v) = t.read_tlv()?;
    if vtag != 0xa0 {
        return None;
    }
    let (stag, serial) = t.read_tlv()?;
    if stag != 0x02 {
        return None;
    }
    Some(bytes_to_decimal(serial))
}

fn random_serial_bytes() -> [u8; 16] {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    buf[0] &= 0x7f;
    if buf.iter().all(|b| *b == 0) {
        buf[15] = 1;
    }
    buf
}

fn build_cert(
    subject_der: &[u8],
    issuer_der: &[u8],
    pub_key: &[u8],
    serial_bytes: &[u8],
    not_before: chrono::DateTime<chrono::Utc>,
    not_after: chrono::DateTime<chrono::Utc>,
    extensions: &[Vec<u8>],
    signing_key: &SigningKey,
) -> Vec<u8> {
    let mut tbs_items = vec![
        der_tlv(0xa0, &der_int_bytes(&[2])),
        der_int_bytes(serial_bytes),
        der_alg_ed25519(),
        issuer_der.to_vec(),
        der_seq(&[der_utctime(not_before), der_utctime(not_after)]),
        subject_der.to_vec(),
        spki_ed25519(pub_key),
    ];
    if !extensions.is_empty() {
        tbs_items.push(der_tlv(0xa3, &der_seq(extensions)));
    }
    let tbs = der_seq(&tbs_items);
    let sig = signing_key.sign(&tbs);
    der_seq(&[
        tbs,
        der_alg_ed25519(),
        der_bit_string(&sig.to_bytes()),
    ])
}

// --------------------------------------------------------------------------- //
// capture.mitm：本地 CA + 动态叶子证书
// --------------------------------------------------------------------------- //

pub struct CertAuthority {
    pub dir: String,
    pub cert_dir: String,
    pub ca_pem: String,
    pub key_pem: String,
    pub common_name: String,
    ca_key: SigningKey,
    ca_subject_der: Vec<u8>,
    ca_serial: String,
    ca_subject_rfc4514: String,
    lock: Mutex<()>,
}

impl CertAuthority {
    pub fn new(ca_dir: &str, common_name: &str) -> RtResult<CertAuthority> {
        let cert_dir = Path::new(ca_dir)
            .join("certs")
            .to_string_lossy()
            .to_string();
        fs::create_dir_all(&cert_dir)?;
        let ca_pem = Path::new(ca_dir).join("ca.pem").to_string_lossy().to_string();
        let key_pem = Path::new(ca_dir).join("ca.key").to_string_lossy().to_string();
        let ca_subject_der = name_cn_o(common_name, Some("SeltranBox"));

        if !(Path::new(&ca_pem).is_file() && Path::new(&key_pem).is_file()) {
            let key = SigningKey::generate(&mut OsRng);
            let pub_key = key.verifying_key().to_bytes();
            let serial = random_serial_bytes();
            let now = chrono::Utc::now();
            let not_before = now + chrono::Duration::days(-1);
            let not_after = now + chrono::Duration::days(3650);
            let basic = der_seq(&[der_boolean_true()]);
            // keyCertSign(5) + cRLSign(6) => 0b00000110，末尾 1 个未使用位
            let key_usage = der_tlv(0x03, &[0x01, 0x06]);
            let exts = vec![
                extension(&OID_BASIC_CONSTRAINTS, true, &basic),
                extension(&OID_KEY_USAGE, true, &key_usage),
            ];
            let cert_der = build_cert(
                &ca_subject_der,
                &ca_subject_der,
                &pub_key,
                &serial,
                not_before,
                not_after,
                &exts,
                &key,
            );
            let key_pem_str = pem_encode("PRIVATE KEY", &pkcs8_ed25519(&key.to_bytes()));
            let cert_pem_str = pem_encode("CERTIFICATE", &cert_der);
            if let Some(parent) = Path::new(&key_pem).parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&key_pem, key_pem_str.as_bytes())?;
            fs::write(&ca_pem, cert_pem_str.as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&key_pem, fs::Permissions::from_mode(0o600));
            }
        }

        let cert_text = fs::read_to_string(&ca_pem)?;
        let cert_der = pem_decode(&cert_text)?;
        let key_text = fs::read_to_string(&key_pem)?;
        if key_text.contains("RSA PRIVATE KEY") || key_text.contains("EC PRIVATE KEY") {
            return Err(RtError::new(
                "E_CRYPTO",
                "现有 CA 私钥为 RSA/EC（Python cryptography 生成），Rust 版仅支持 Ed25519 CA；请换用空目录",
            ));
        }
        let key_der = pem_decode(&key_text)?;
        if !key_der.windows(3).any(|w| w == [0x06, 0x03, 0x2b]) || key_der.len() < 32 {
            return Err(RtError::new(
                "E_CRYPTO",
                "现有 CA 私钥不是 Ed25519 PKCS#8（可能来自 Python 版），Rust 版无法继续签名",
            ));
        }
        let seed_slice = &key_der[key_der.len() - 32..];
        let mut seed = [0u8; 32];
        seed.copy_from_slice(seed_slice);
        let ca_key = SigningKey::from_bytes(&seed);
        let ca_serial = parse_cert_serial(&cert_der).unwrap_or_else(|| "0".to_string());
        let ca_subject_rfc4514 = format!("O=SeltranBox,CN={}", common_name);
        Ok(CertAuthority {
            dir: ca_dir.to_string(),
            cert_dir,
            ca_pem,
            key_pem,
            common_name: common_name.to_string(),
            ca_key,
            ca_subject_der,
            ca_serial,
            ca_subject_rfc4514,
            lock: Mutex::new(()),
        })
    }

    /// 为该 host 签发叶子证书，返回 (cert_pem_path, key_pem_path)。
    pub fn issue(&self, host: &str) -> RtResult<(String, String)> {
        let safe: String = host
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .take(120)
            .collect();
        let cert_path = Path::new(&self.cert_dir)
            .join(format!("{}.pem", safe))
            .to_string_lossy()
            .to_string();
        let key_path = Path::new(&self.cert_dir)
            .join(format!("{}.key", safe))
            .to_string_lossy()
            .to_string();
        let _g = self.lock.lock().map_err(|_| RtError::internal("CA lock poisoned"))?;
        if Path::new(&cert_path).is_file() && Path::new(&key_path).is_file() {
            return Ok((cert_path, key_path));
        }
        let key = SigningKey::generate(&mut OsRng);
        let pub_key = key.verifying_key().to_bytes();
        let serial = random_serial_bytes();
        let cn = truncate_chars(host, 64);
        let subject_der = name_cn_o(&cn, None);
        let now = chrono::Utc::now();
        let not_before = now + chrono::Duration::days(-1);
        let not_after = now + chrono::Duration::days(825);

        let san_value: Vec<u8> = match host.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => der_seq(&[der_tlv(0x87, &ip.octets())]),
            Err(_) => der_seq(&[der_tlv(0x82, host.as_bytes())]),
        };
        let basic = der_seq(&[]);
        let eku = der_seq(&[der_oid(&OID_SERVER_AUTH)]);
        let exts = vec![
            extension(&OID_SAN, false, &san_value),
            extension(&OID_BASIC_CONSTRAINTS, true, &basic),
            extension(&OID_EKU, false, &eku),
        ];
        let cert_der = build_cert(
            &subject_der,
            &self.ca_subject_der,
            &pub_key,
            &serial,
            not_before,
            not_after,
            &exts,
            &self.ca_key,
        );
        let key_pem_str = pem_encode("PRIVATE KEY", &pkcs8_ed25519(&key.to_bytes()));
        let cert_pem_str = pem_encode("CERTIFICATE", &cert_der);
        fs::write(&key_path, key_pem_str.as_bytes())?;
        fs::write(&cert_path, cert_pem_str.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        }
        Ok((cert_path, key_path))
    }

    pub fn info(&self) -> Value {
        let pem = fs::read_to_string(&self.ca_pem).unwrap_or_default();
        json!({
            "caPem": self.ca_pem,
            "caKey": self.key_pem,
            "certDir": self.cert_dir,
            "subject": self.ca_subject_rfc4514,
            "serial": self.ca_serial,
            "pem": pem,
            "install": [
                "把 ca.pem 安装为受信任根证书（操作系统/浏览器级用户操作）",
                "Android: 设置 → 安全 → 从存储设备安装",
                "macOS: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem",
                "Windows: certutil -addstore -f ROOT ca.pem",
                "Python/Node 客户端: REQUESTS_CA_BUNDLE / NODE_EXTRA_CA_CERTS 指向 ca.pem",
            ],
        })
    }
}

/// 单个 CONNECT 会话的 MITM 入口。
///
/// 证书签发逻辑保留；TLS 服务端终止在当前固定依赖下不可用，因此返回明确错误，
/// 不伪装成功。
pub struct MitmSession {
    pub ca: Arc<CertAuthority>,
    pub rec: Arc<Mutex<HarRecorder>>,
    pub policy: Policy,
    pub note: String,
}

impl MitmSession {
    pub fn new(
        ca: Arc<CertAuthority>,
        rec: Arc<Mutex<HarRecorder>>,
        policy: Policy,
        note: &str,
    ) -> MitmSession {
        MitmSession {
            ca,
            rec,
            policy,
            note: note.to_string(),
        }
    }

    pub fn run(&self, client: &mut TcpStream, target: &str) -> RtResult<()> {
        let host = match target.rsplit_once(':') {
            Some((h, _)) => h.to_string(),
            None => target.to_string(),
        };
        let (cert_path, _key_path) = self.ca.issue(&host)?;
        let msg = format!(
            "MITM TLS 终止不支持：固定依赖无 TLS 服务端库（已为 {} 生成证书 {}），无法解密 HTTPS 隧道 {}",
            host, cert_path, target
        );
        {
            if let Ok(mut rec) = self.rec.lock() {
                rec.add(
                    "CONNECT",
                    &format!("https://{}/", target),
                    0,
                    &[],
                    &[],
                    &[],
                    &[],
                    &now_utc_ms(),
                    0,
                    &format!("mitm-unsupported: {}", truncate_chars(&msg, 200)),
                    true,
                    "",
                );
                let _ = rec.save();
            }
        }
        let body = msg.as_bytes();
        let head = format!(
            "HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        let _ = client.write_all(&out);
        let _ = client.flush();
        let _ = &self.policy;
        let _ = &self.note;
        Err(RtError::new("E_MITM_UNSUPPORTED", msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "seltranbox_cap_test_{}_{}_{}",
            std::process::id(),
            name,
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::create_dir_all(&p);
        p
    }

    #[test]
    fn shell_exec_basic() {
        let cmd = if cfg!(windows) { "echo hi" } else { "printf hi" };
        let res = shell_exec(cmd, None, 0, None, 0).unwrap();
        assert_eq!(res["code"], json!(0));
        assert_eq!(res["stdout"].as_str().unwrap().trim(), "hi");
        assert_eq!(res["timedOut"], json!(false));
        assert_eq!(res["truncated"], json!(false));
        let err = shell_exec("   ", None, 0, None, 0).unwrap_err();
        assert_eq!(err.code, "E_BAD_ARGS");
    }

    #[test]
    fn shell_exec_env_and_truncate() {
        let cmd = if cfg!(windows) {
            "echo %SELTRANTEST%"
        } else {
            "printf %s \"$SELTRANTEST\""
        };
        let env = json!({"SELTRANTEST": "abc123"});
        let res = shell_exec(cmd, None, 5000, Some(&env), 3).unwrap();
        assert_eq!(res["stdout"], json!("abc"));
        assert_eq!(res["truncated"], json!(false));
    }

    #[test]
    fn cert_authority_generate_and_issue() {
        let dir = tmp_dir("ca");
        let dir_s = dir.to_string_lossy().to_string();
        let ca = CertAuthority::new(&dir_s, "SeltranBox Local CA").unwrap();
        assert!(Path::new(&ca.ca_pem).is_file());
        assert!(Path::new(&ca.key_pem).is_file());
        let info = ca.info();
        assert_eq!(info["subject"], json!("O=SeltranBox,CN=SeltranBox Local CA"));
        assert!(info["pem"].as_str().unwrap().starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(info["serial"].as_str().unwrap().chars().all(|c| c.is_ascii_digit()));
        let (cert, key) = ca.issue("example.com").unwrap();
        assert!(Path::new(&cert).is_file());
        assert!(Path::new(&key).is_file());
        assert!(fs::read_to_string(&cert).unwrap().starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(fs::read_to_string(&key).unwrap().starts_with("-----BEGIN PRIVATE KEY-----"));
        // 同 host 再次 issue 复用同一对文件
        let (cert2, key2) = ca.issue("example.com").unwrap();
        assert_eq!(cert, cert2);
        assert_eq!(key, key2);
        // 重新加载持久化的 CA，serial 一致
        let ca2 = CertAuthority::new(&dir_s, "SeltranBox Local CA").unwrap();
        assert_eq!(ca2.info()["serial"], info["serial"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ws_rejects_bad_url() {
        let err = ws_exchange("http://example.com", &json!([]), 1, 1000, None, true, 0)
            .unwrap_err();
        assert_eq!(err.code, "E_BAD_URL");
        let err2 = ws_exchange("wss://example.com", &json!([]), 1, 1000, None, false, 0)
            .unwrap_err();
        assert_eq!(err2.code, "E_WEBSOCKET");
    }
}
