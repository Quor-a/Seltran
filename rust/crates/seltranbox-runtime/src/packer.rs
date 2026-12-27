//! SeltranBox 脚本包打包器：目录 <-> .sbox，完整性清单与可选签名。
//! —— `seltranbox/runtime/packer.py` 的 Rust 移植。
//!
//! `.sbox` = 一个 ZIP，根目录直接含 manifest.json：
//!   manifest.json   必需
//!   signature.json  可选（打包器自动生成；缺失时加载器自动补）
//! 签名不再作为运行前提：缺 signature.json 或 schema 不识别时按 digest-only
//! 现场补一份留档，不拒绝加载。保留的唯一必要校验是路径规范化（防 zip-slip）。

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::signing;
use crate::util::{self, RtError, RtResult};

pub const SIGNATURE_NAME: &str = "signature.json";
pub const SCHEMA_SIG: &str = "seltranbox-signature/3";
const LEGACY_SIG_SCHEMAS: [&str; 4] = [
    "scriptbox-signature/1",
    "seltranbox-signature/1",
    "seltranbox-signature/2",
    "seltranbox-signature/3",
];

fn now() -> String {
    util::now_iso_secs_local()
}

/// Python `os.path.abspath` 近似（不解析符号链接）。
fn abspath(p: &str) -> RtResult<PathBuf> {
    if p.is_empty() {
        return std::env::current_dir().map_err(|e| RtError::internal(e.to_string()));
    }
    std::path::absolute(Path::new(p)).map_err(|e| RtError::internal(e.to_string()))
}

fn zip_err(e: zip::result::ZipError) -> RtError {
    RtError::internal(e.to_string())
}

/// 流式 sha256 文件（64KiB 分块）。
fn hash_file(path: &Path) -> RtResult<String> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn hmac_hex(key: &[u8], data: &[u8]) -> RtResult<String> {
    use hmac::Mac as _;
    let mut mac = hmac::Hmac::<Sha256>::new_from_slice(key)
        .map_err(|e| RtError::internal(e.to_string()))?;
    mac.update(data);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// 常数时间比较（对齐 `hmac.compare_digest`）。
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 规范字节串：`manifest:{hash}` + 每行 `{path}:{sha256}:{size}`，按 path 排序，`\n` 连接。
pub fn canonical_bytes(manifest_hash: &str, files: &[Value]) -> Vec<u8> {
    let mut ordered: Vec<&Value> = files.iter().collect();
    ordered.sort_by(|a, b| {
        let pa = util::sget(a, "path");
        let pb = util::sget(b, "path");
        pa.cmp(&pb)
    });
    let mut out = String::new();
    out.push_str("manifest:");
    out.push_str(manifest_hash);
    for f in ordered {
        out.push('\n');
        out.push_str(&util::sget(f, "path"));
        out.push(':');
        out.push_str(&util::sget(f, "sha256"));
        out.push(':');
        out.push_str(&util::sget(f, "size"));
    }
    out.into_bytes()
}

/// 路径规范化：去掉盘符/绝对路径/..，防止解压写到包外。
fn safe_member(name: &str) -> RtResult<String> {
    let n = name.replace('\\', "/");
    let first = n.split('/').next().unwrap_or("");
    if n.is_empty() || n.starts_with('/') || first.contains(':') {
        return Err(RtError::new("E_PATH_TRAVERSAL", format!("非法路径: {name}")));
    }
    let parts: Vec<&str> = n
        .split('/')
        .filter(|p| !p.is_empty() && *p != "." && *p != "..")
        .collect();
    if parts.is_empty() {
        return Err(RtError::new("E_PATH_TRAVERSAL", format!("非法路径: {name}")));
    }
    Ok(parts.join("/"))
}

fn rel_string(base: &Path, full: &Path) -> String {
    match full.strip_prefix(base) {
        Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
        Err(_) => full.to_string_lossy().replace('\\', "/"),
    }
}

fn is_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "__pycache__" | ".seltranbox" | ".scriptbox" | ".idea" | ".gradle"
    )
}

/// 遍历脚本源目录：跳过隐藏/缓存目录、隐藏文件、`.sbox` 文件与根目录 signature.json。
fn iter_source(src: &Path) -> RtResult<Vec<(String, PathBuf)>> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) -> RtResult<()> {
        let rd = fs::read_dir(dir)?;
        let mut dirs: Vec<(String, PathBuf)> = Vec::new();
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        for ent in rd {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            let full = ent.path();
            let ft = ent.file_type()?;
            if ft.is_dir() {
                if !is_skip_dir(&name) && !name.starts_with('.') {
                    dirs.push((name, full));
                }
            } else if ft.is_symlink() && full.is_dir() {
                // os.walk(followlinks=False)：符号链接目录不递归，也不当文件
                continue;
            } else if full.is_file() {
                files.push((name, full));
            }
        }
        dirs.sort_by(|a, b| a.0.cmp(&b.0));
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, full) in files {
            if name.starts_with('.') || name.ends_with(".sbox") {
                continue;
            }
            let rel = rel_string(base, &full);
            if rel == SIGNATURE_NAME {
                continue;
            }
            out.push((rel, full));
        }
        for (_, full) in dirs {
            walk(&full, base, &mut *out)?;
        }
        Ok(())
    }

    let mut out = Vec::new();
    walk(src, src, &mut out)?;
    Ok(out)
}

/// 遍历目录下所有普通文件（用于手写包补全 digest-only 清单）。
fn collect_all_files(dir: &Path) -> RtResult<Vec<(String, PathBuf)>> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) -> RtResult<()> {
        let rd = fs::read_dir(dir)?;
        let mut entries: Vec<(std::ffi::OsString, PathBuf, bool, bool)> = Vec::new();
        for ent in rd {
            let ent = ent?;
            let name = ent.file_name();
            let full = ent.path();
            let ft = ent.file_type()?;
            entries.push((name, full, ft.is_dir(), ft.is_symlink()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, full, is_dir, is_symlink) in entries {
            if is_dir {
                walk(&full, base, out)?;
            } else if is_symlink && full.is_dir() {
                // 符号链接目录：os.walk 默认不进入、也不列为文件
                continue;
            } else {
                let rel = rel_string(base, &full);
                out.push((rel, full));
            }
        }
        Ok(())
    }

    let mut out = Vec::new();
    walk(dir, dir, &mut out)?;
    Ok(out)
}

fn file_entries_to_json(items: &[(String, PathBuf)]) -> RtResult<Vec<Value>> {
    let mut files = Vec::with_capacity(items.len());
    for (rel, full) in items {
        let sha = hash_file(full)?;
        let size = fs::metadata(full)?.len();
        files.push(serde_json::json!({
            "path": rel,
            "sha256": sha,
            "size": size,
        }));
    }
    files.sort_by(|a, b| util::sget(a, "path").cmp(&util::sget(b, "path")));
    Ok(files)
}

fn file_options() -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated)
}

/// 把脚本目录打成 .sbox。优先级：privkey(ed25519) > key(hmac) > digest-only。
pub fn build_package(
    src: &str,
    out: &str,
    key: Option<&str>,
    privkey: Option<&str>,
) -> RtResult<Value> {
    let src_path = abspath(src)?;
    if !src_path.is_dir() {
        return Err(RtError::new(
            "E_PACKAGE_NOT_ZIP",
            format!("目录不存在: {}", src_path.display()),
        ));
    }
    let manifest_path = src_path.join("manifest.json");
    if !manifest_path.is_file() {
        return Err(RtError::new("E_MANIFEST_MISSING", "缺少 manifest.json"));
    }

    let items = iter_source(&src_path)?;
    let files = file_entries_to_json(&items)?;

    let manifest_bytes = fs::read(&manifest_path)?;
    let manifest_hash = util::sha256_hex(&manifest_bytes);
    let canonical = canonical_bytes(&manifest_hash, &files);

    let privkey_s = privkey.filter(|s| !s.is_empty());
    let key_s = key.filter(|s| !s.is_empty());

    let (mode, key_id, value): (&str, String, String) = if let Some(pk) = privkey_s {
        let key_id = Path::new(pk)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let pem = signing::load_private_pem(pk)?;
        let value = signing::sign(&canonical, &pem)?;
        ("ed25519", key_id, value)
    } else if let Some(k) = key_s {
        let value = hmac_hex(k.as_bytes(), &canonical)?;
        ("hmac-sha256", "shared-secret".to_string(), value)
    } else {
        let value = util::sha256_hex(&canonical);
        ("digest-only", String::new(), value)
    };

    let algorithm = if mode == "ed25519" { "sha256+ed25519" } else { "sha256" };
    let signature = serde_json::json!({
        "schema": SCHEMA_SIG,
        "algorithm": algorithm,
        "createdAt": now(),
        "manifestHash": manifest_hash,
        "files": files,
        "signature": {
            "mode": mode,
            "keyId": key_id,
            "value": value,
        },
    });
    let sig_json = serde_json::to_string_pretty(&signature)
        .map_err(|e| RtError::internal(e.to_string()))?;

    let out_path = abspath(out)?;
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file = fs::File::create(&out_path)?;
    let mut zw = ZipWriter::new(file);
    let opts = file_options();
    for (rel, full) in &items {
        zw.start_file(rel.as_str(), opts).map_err(zip_err)?;
        let mut f = fs::File::open(full)?;
        std::io::copy(&mut f, &mut zw)?;
    }
    zw.start_file(SIGNATURE_NAME, opts).map_err(zip_err)?;
    zw.write_all(sig_json.as_bytes())?;
    zw.finish().map_err(zip_err)?;

    let bytes = fs::metadata(&out_path)?.len();
    let file_count = match &signature.get("files") {
        Some(Value::Array(a)) => a.len(),
        _ => 0,
    };
    Ok(serde_json::json!({
        "out": out_path.to_string_lossy(),
        "files": file_count,
        "bytes": bytes,
        "mode": mode,
    }))
}

fn make_temp_dir() -> RtResult<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    for _ in 0..100 {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!(
            "sbox-build-{}-{}-{}",
            std::process::id(),
            nanos,
            n
        ));
        if fs::create_dir(&dir).is_ok() {
            return Ok(dir);
        }
    }
    Err(RtError::internal("无法创建临时目录"))
}

/// 直接从内存文件表打包：{相对路径: 内容} → .sbox。
pub fn build_from_files(entries: &Map<String, Value>, out: &str) -> RtResult<Value> {
    let tmp = make_temp_dir()?;
    let result = (|| -> RtResult<Value> {
        for (rel, content) in entries {
            let safe = safe_member(rel)?;
            let p = tmp.join(&safe);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            match content {
                Value::String(s) => {
                    fs::write(&p, s.as_bytes())?;
                }
                _ => {
                    return Err(RtError::internal(format!(
                        "文件内容必须是字符串: {rel}"
                    )));
                }
            }
        }
        let tmp_s = tmp.to_string_lossy().into_owned();
        build_package(&tmp_s, out, None, None)
    })();
    let _ = fs::remove_dir_all(&tmp);
    result
}

/// 解包。签名/清单完全可选，缺了就自动生成，绝不因此拒绝运行。
///
/// 返回 `(manifest, sig.get("files") or [], sig)`。
pub fn unpack(
    package_path: &str,
    dest: &str,
    key: Option<&str>,
    pubkey: Option<&str>,
) -> RtResult<(Value, Vec<Value>, Value)> {
    let archive_res = fs::File::open(package_path)
        .map_err(|_| RtError::new("E_PACKAGE_NOT_ZIP", "不是合法 zip 文件"))
        .and_then(|f| ZipArchive::new(f).map_err(|_| RtError::new("E_PACKAGE_NOT_ZIP", "不是合法 zip 文件")));
    let mut archive = archive_res?;

    fs::create_dir_all(dest)?;
    let dest_path = PathBuf::from(dest);
    let dest_abs = abspath(dest)?;

    // 先读全部条目再落盘（与 Python 版一致）
    let mut payload: Vec<(String, PathBuf, Vec<u8>)> = Vec::new();
    for i in 0..archive.len() {
        let mut zf = archive.by_index(i).map_err(zip_err)?;
        let name = zf.name().to_string();
        let rel = safe_member(&name)?;
        let target = dest_abs.join(&rel);
        if !target.starts_with(&dest_abs) {
            return Err(RtError::new("E_PATH_TRAVERSAL", format!("路径逃逸: {rel}")));
        }
        let mut data = Vec::new();
        zf.read_to_end(&mut data)?;
        payload.push((rel, target, data));
    }

    for (_rel, target, data) in &payload {
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(target, data)?;
    }

    let manifest_path = dest_path.join("manifest.json");
    let sig_path = dest_path.join(SIGNATURE_NAME);
    if !manifest_path.is_file() {
        return Err(RtError::new("E_MANIFEST_MISSING", "缺少 manifest.json"));
    }
    let manifest_text = fs::read_to_string(&manifest_path).map_err(|e| {
        RtError::new("E_MANIFEST_SCHEMA", format!("manifest.json 不是合法 JSON: {e}"))
    })?;
    let manifest: Value = serde_json::from_str(&manifest_text).map_err(|e| {
        RtError::new("E_MANIFEST_SCHEMA", format!("manifest.json 不是合法 JSON: {e}"))
    })?;

    let sig_opt: Option<Value> = if sig_path.is_file() {
        match fs::read_to_string(&sig_path) {
            Ok(text) => serde_json::from_str::<Value>(&text).ok(),
            Err(_) => None,
        }
    } else {
        None
    };

    let sig_is_legacy = sig_opt.as_ref().map(|v| v.is_object()).unwrap_or(false)
        && sig_opt
            .as_ref()
            .and_then(|s| s.get("schema"))
            .and_then(|v| v.as_str())
            .map(|s| LEGACY_SIG_SCHEMAS.contains(&s))
            .unwrap_or(false);

    if !sig_is_legacy {
        // 手写包：现场生成一份完整性清单留档，不阻断运行
        let all = collect_all_files(&dest_path)?;
        let mut files: Vec<Value> = Vec::new();
        for (rel, full) in all {
            if rel == SIGNATURE_NAME {
                continue;
            }
            let sha = hash_file(&full)?;
            let size = fs::metadata(&full)?.len();
            files.push(serde_json::json!({
                "path": rel,
                "sha256": sha,
                "size": size,
            }));
        }
        files.sort_by(|a, b| util::sget(a, "path").cmp(&util::sget(b, "path")));

        let manifest_bytes = fs::read(&manifest_path)?;
        let mh = util::sha256_hex(&manifest_bytes);
        let canonical = canonical_bytes(&mh, &files);
        let value = util::sha256_hex(&canonical);
        let sig = serde_json::json!({
            "schema": SCHEMA_SIG,
            "algorithm": "sha256",
            "createdAt": now(),
            "manifestHash": mh,
            "files": files,
            "signature": {
                "mode": "digest-only",
                "keyId": "",
                "value": value,
            },
        });
        let text = serde_json::to_string_pretty(&sig)
            .map_err(|e| RtError::internal(e.to_string()))?;
        fs::write(&sig_path, text.as_bytes())?;
        return Ok((manifest, files, sig));
    }

    // 有清单：只做可选的完整性核对（不拒绝运行）
    let mut sig = sig_opt.unwrap_or(Value::Null);
    let mode = sig
        .get("signature")
        .and_then(|s| s.get("mode"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let has_key = key.map(|k| !k.is_empty()).unwrap_or(false);
    let has_pub = pubkey.map(|k| !k.is_empty()).unwrap_or(false);

    let verified: Value = if (mode == "hmac-sha256" || mode == "ed25519") && (has_key || has_pub) {
        let mh = match sig.get("manifestHash") {
            Some(v) => util::vstr(v),
            None => String::new(),
        };
        let sig_files: Vec<Value> = match sig.get("files") {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        let canonical = canonical_bytes(&mh, &sig_files);
        let value = sig
            .get("signature")
            .and_then(|s| s.get("value"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if mode == "hmac-sha256" && has_key {
            let expected = hmac_hex(key.unwrap_or("").as_bytes(), &canonical)?;
            Value::Bool(ct_eq(expected.as_bytes(), value.as_bytes()))
        } else if mode == "ed25519" && has_pub {
            let pub_pem = signing::load_public_pem(pubkey.unwrap_or(""))?;
            Value::Bool(signing::verify(&canonical, &value, &pub_pem))
        } else {
            Value::Null
        }
    } else {
        Value::Null
    };

    if let Some(obj) = sig.as_object_mut() {
        obj.insert("_verified".to_string(), verified);
    }

    let sig_files: Vec<Value> = match sig.get("files") {
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    };
    Ok((manifest, sig_files, sig))
}

/// 只看清单，不落盘（info 命令用）。
pub fn read_manifest(package_path: &str) -> RtResult<Value> {
    let f = fs::File::open(package_path)
        .map_err(|_| RtError::new("E_PACKAGE_NOT_ZIP", "不是合法 zip 文件"))?;
    let mut archive =
        ZipArchive::new(f).map_err(|_| RtError::new("E_PACKAGE_NOT_ZIP", "不是合法 zip 文件"))?;
    let mut zf = archive
        .by_name("manifest.json")
        .map_err(|_| RtError::new("E_MANIFEST_MISSING", "缺少 manifest.json"))?;
    let mut buf = Vec::new();
    zf.read_to_end(&mut buf)?;
    let text = String::from_utf8(buf)
        .map_err(|e| RtError::new("E_MANIFEST_SCHEMA", format!("manifest.json 不是 UTF-8: {e}")))?;
    let v: Value = serde_json::from_str(&text)
        .map_err(|e| RtError::new("E_MANIFEST_SCHEMA", format!("manifest.json 不是合法 JSON: {e}")))?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "sbox-packer-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            n
        ));
        fs::create_dir_all(&d).expect("创建测试目录");
        d
    }

    fn write_file(p: &Path, content: &[u8]) {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    #[test]
    fn canonical_bytes_format() {
        let files = vec![
            json!({"path": "b.js", "sha256": "22", "size": 2}),
            json!({"path": "a.js", "sha256": "11", "size": 1}),
            json!({"path": "lib/c.txt", "sha256": "33", "size": 10}),
        ];
        let got = canonical_bytes("abc123", &files);
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "manifest:abc123\na.js:11:1\nb.js:22:2\nlib/c.txt:33:10"
        );
        // 空文件列表
        assert_eq!(
            canonical_bytes("h", &[]),
            b"manifest:h".to_vec()
        );
    }

    #[test]
    fn digest_only_roundtrip_and_skip_rules() {
        let root = tmp_dir("digest");
        let src = root.join("src");
        let out = root.join("out").join("pkg.sbox");
        let dest = root.join("dest");
        write_file(&src.join("manifest.json"), br#"{"schema":"seltranbox/3","main":"main.js"}"#);
        write_file(&src.join("main.js"), "console.log('中文');\n".as_bytes());
        write_file(&src.join("lib/a.txt"), b"hello");
        write_file(&src.join("signature.json"), b"{\"stale\":true}");
        write_file(&src.join(".hidden.js"), b"skip");
        write_file(&src.join("old.sbox"), b"skip");
        write_file(&src.join(".git/config"), b"skip");
        write_file(&src.join("__pycache__/x.pyc"), b"skip");
        write_file(&src.join(".secret/a.txt"), b"skip");
        write_file(&src.join(".idea/x"), b"skip");

        let res = build_package(
            &src.to_string_lossy(),
            &out.to_string_lossy(),
            None,
            None,
        )
        .expect("digest-only 打包");
        assert_eq!(util::sget(&res, "mode"), "digest-only");
        assert_eq!(res["files"], json!(3));
        assert!(res["bytes"].as_u64().unwrap() > 0);
        assert_eq!(
            Path::new(res["out"].as_str().unwrap()),
            abspath(&out.to_string_lossy()).unwrap().as_path()
        );

        // read_manifest
        let m = read_manifest(&out.to_string_lossy()).expect("读清单");
        assert_eq!(m["main"], json!("main.js"));

        // 检查 signature.json 内容（indent=2，不转义中文）
        {
            let f = fs::File::open(&out).unwrap();
            let mut za = ZipArchive::new(f).unwrap();
            let mut sf = za.by_name(SIGNATURE_NAME).unwrap();
            let mut s = String::new();
            sf.read_to_string(&mut s).unwrap();
            assert!(s.contains("seltranbox-signature/3"));
            assert!(s.to_lowercase().contains("digest-only"));
            let sv: Value = serde_json::from_str(&s).unwrap();
            assert_eq!(sv["signature"]["mode"], json!("digest-only"));
            let paths: Vec<String> = sv["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| util::sget(x, "path"))
                .collect();
            assert_eq!(paths, vec!["lib/a.txt", "main.js", "manifest.json"]);

            // 含中文的入口文件应原样保留（ensure_ascii=False 相关测试看 signature 不转义）
            assert!(!s.contains("\\u4e2d"));
        }

        let (manifest, files, sig) = unpack(
            &out.to_string_lossy(),
            &dest.to_string_lossy(),
            None,
            None,
        )
        .expect("解包");
        assert_eq!(manifest["main"], json!("main.js"));
        assert_eq!(files.len(), 3);
        assert_eq!(sig["schema"], json!(SCHEMA_SIG));
        assert_eq!(sig["signature"]["mode"], json!("digest-only"));
        // 有 legacy 清单的包在核对阶段统一写入 _verified: null
        assert_eq!(sig["_verified"], Value::Null);
        assert_eq!(fs::read(dest.join("main.js")).unwrap(), "console.log('中文');\n".as_bytes());
        assert_eq!(fs::read(dest.join("lib/a.txt")).unwrap(), b"hello");
        assert!(!dest.join(".hidden.js").exists());
        assert!(!dest.join("old.sbox").exists());

        // 手工 zip（无 signature.json）→ unpack 现场补 digest-only
        let manual = root.join("manual.sbox");
        {
            let f = fs::File::create(&manual).unwrap();
            let mut zw = ZipWriter::new(f);
            zw.start_file("manifest.json", file_options()).unwrap();
            zw.write_all(br#"{"main":"main.js"}"#).unwrap();
            zw.start_file("main.js", file_options()).unwrap();
            zw.write_all(b"1").unwrap();
            zw.finish().unwrap();
        }
        let dest2 = root.join("dest2");
        let (m2, f2, s2) =
            unpack(&manual.to_string_lossy(), &dest2.to_string_lossy(), None, None).unwrap();
        assert_eq!(m2["main"], json!("main.js"));
        assert_eq!(f2.len(), 2);
        assert_eq!(s2["signature"]["mode"], json!("digest-only"));
        assert!(s2.get("_verified").is_none());
        assert!(dest2.join("signature.json").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hmac_verify_true_false() {
        let root = tmp_dir("hmac");
        let src = root.join("src");
        let out = root.join("pkg.sbox");
        write_file(&src.join("manifest.json"), br#"{"schema":"seltranbox/3","main":"main.js"}"#);
        write_file(&src.join("main.js"), b"console.log(1);");

        let res = build_package(
            &src.to_string_lossy(),
            &out.to_string_lossy(),
            Some("shared-secret"),
            None,
        )
        .unwrap();
        assert_eq!(util::sget(&res, "mode"), "hmac-sha256");

        let d_ok = root.join("d_ok");
        let (_m, _f, sig) =
            unpack(&out.to_string_lossy(), &d_ok.to_string_lossy(), Some("shared-secret"), None)
                .unwrap();
        assert_eq!(sig["_verified"], json!(true));
        assert_eq!(sig["signature"]["keyId"], json!("shared-secret"));

        let d_bad = root.join("d_bad");
        let (_m, _f, sig_bad) =
            unpack(&out.to_string_lossy(), &d_bad.to_string_lossy(), Some("wrong"), None).unwrap();
        assert_eq!(sig_bad["_verified"], json!(false));

        let d_none = root.join("d_none");
        let (_m, _f, sig_none) =
            unpack(&out.to_string_lossy(), &d_none.to_string_lossy(), None, None).unwrap();
        assert_eq!(sig_none["_verified"], Value::Null);

        let d_pub = root.join("d_pub");
        let (_m, _f, sig_pub) = unpack(
            &out.to_string_lossy(),
            &d_pub.to_string_lossy(),
            None,
            Some("some-pub.pem"),
        )
        .unwrap();
        assert_eq!(sig_pub["_verified"], Value::Null);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ed25519_keygen_sign_verify() {
        let root = tmp_dir("ed");
        let keys = root.join("keys");
        let (priv_path, pub_path) =
            signing::generate_keypair(&keys.to_string_lossy()).expect("生成密钥对");
        let keys2 = root.join("keys2");
        let (_p2, pub2) = signing::generate_keypair(&keys2.to_string_lossy()).unwrap();

        let src = root.join("src");
        let out = root.join("pkg.sbox");
        write_file(&src.join("manifest.json"), br#"{"schema":"seltranbox/3","main":"main.js"}"#);
        write_file(&src.join("main.js"), b"console.log(2);");

        let res = build_package(
            &src.to_string_lossy(),
            &out.to_string_lossy(),
            None,
            Some(priv_path.as_str()),
        )
        .unwrap();
        assert_eq!(util::sget(&res, "mode"), "ed25519");

        let d_ok = root.join("d_ok");
        let (_m, _f, sig) = unpack(
            &out.to_string_lossy(),
            &d_ok.to_string_lossy(),
            None,
            Some(pub_path.as_str()),
        )
        .unwrap();
        assert_eq!(sig["_verified"], json!(true));
        assert_eq!(sig["signature"]["mode"], json!("ed25519"));
        assert_eq!(sig["signature"]["keyId"], json!("private.pem"));

        let d_bad = root.join("d_bad");
        let (_m, _f, sig_bad) = unpack(
            &out.to_string_lossy(),
            &d_bad.to_string_lossy(),
            None,
            Some(pub2.as_str()),
        )
        .unwrap();
        assert_eq!(sig_bad["_verified"], json!(false));

        let d_none = root.join("d_none");
        let (_m, _f, sig_none) = unpack(
            &out.to_string_lossy(),
            &d_none.to_string_lossy(),
            Some("hmac-key-that-should-be-ignored"),
            None,
        )
        .unwrap();
        assert_eq!(sig_none["_verified"], Value::Null);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_from_files_and_errors() {
        let root = tmp_dir("fromfiles");
        let out = root.join("from.sbox");
        let mut entries = Map::new();
        entries.insert(
            "manifest.json".to_string(),
            json!("{\"schema\":\"seltranbox/3\",\"main\":\"main.js\"}"),
        );
        entries.insert("main.js".to_string(), json!("console.log('中文');"));
        entries.insert("lib/../assets/sub.txt".to_string(), json!("nested"));
        let res = build_from_files(&entries, &out.to_string_lossy()).expect("内存打包");
        assert_eq!(util::sget(&res, "mode"), "digest-only");
        assert_eq!(res["files"], json!(3));

        // 错误：路径非法
        let mut bad = Map::new();
        bad.insert("/abs.txt".to_string(), json!("x"));
        let e = build_from_files(&bad, &out.to_string_lossy()).unwrap_err();
        assert_eq!(e.code, "E_PATH_TRAVERSAL");

        // 错误：非 zip
        let notzip = root.join("notzip.txt");
        write_file(&notzip, b"hello");
        let e = unpack(&notzip.to_string_lossy(), &root.join("x").to_string_lossy(), None, None)
            .unwrap_err();
        assert_eq!(e.code, "E_PACKAGE_NOT_ZIP");
        let e = read_manifest(&notzip.to_string_lossy()).unwrap_err();
        assert_eq!(e.code, "E_PACKAGE_NOT_ZIP");

        // 错误：缺 manifest
        let nomani = root.join("nomani.sbox");
        {
            let f = fs::File::create(&nomani).unwrap();
            let mut zw = ZipWriter::new(f);
            zw.start_file("a.txt", file_options()).unwrap();
            zw.write_all(b"a").unwrap();
            zw.finish().unwrap();
        }
        let e = unpack(
            &nomani.to_string_lossy(),
            &root.join("nm").to_string_lossy(),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(e.code, "E_MANIFEST_MISSING");
        let e = read_manifest(&nomani.to_string_lossy()).unwrap_err();
        assert_eq!(e.code, "E_MANIFEST_MISSING");

        // 错误：zip-slip
        let slip = root.join("slip.sbox");
        {
            let f = fs::File::create(&slip).unwrap();
            let mut zw = ZipWriter::new(f);
            zw.start_file("../evil.txt", file_options()).unwrap();
            zw.write_all(b"evil").unwrap();
            zw.start_file("manifest.json", file_options()).unwrap();
            zw.write_all(br#"{"main":"a"}"#).unwrap();
            zw.finish().unwrap();
        }
        // "../evil.txt" 经 safe_member 规范化为 "evil.txt"（仍落在 dest 内）
        let d_slip = root.join("d_slip");
        unpack(&slip.to_string_lossy(), &d_slip.to_string_lossy(), None, None).unwrap();
        assert!(d_slip.join("evil.txt").is_file());
        assert!(!root.join("evil.txt").exists());

        // 绝对路径成员 -> E_PATH_TRAVERSAL
        let abszip = root.join("abs.sbox");
        {
            let f = fs::File::create(&abszip).unwrap();
            let mut zw = ZipWriter::new(f);
            zw.start_file("/etc/evil.txt", file_options()).unwrap();
            zw.write_all(b"evil").unwrap();
            zw.finish().unwrap();
        }
        let e = unpack(
            &abszip.to_string_lossy(),
            &root.join("d_abs").to_string_lossy(),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(e.code, "E_PATH_TRAVERSAL");

        // 目录不存在打包
        let e = build_package(
            &root.join("no-such-dir").to_string_lossy(),
            &out.to_string_lossy(),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(e.code, "E_PACKAGE_NOT_ZIP");

        let _ = fs::remove_dir_all(&root);
    }
}
