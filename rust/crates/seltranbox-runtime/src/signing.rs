//! SeltranBox 非对称签名（Ed25519）—— `seltranbox/runtime/signing.py` 的 Rust 移植。
//!
//! 兼容 Python `cryptography` 的 PEM 格式：
//!   - 私钥 PKCS8：`-----BEGIN PRIVATE KEY-----`（DER 前缀 + 32 字节 seed）
//!   - 公钥 SPKI：`-----BEGIN PUBLIC KEY-----`（DER 前缀 + 32 字节公钥）
//! 解析时 base64 解码后取末 32 字节；签名输出标准 base64。

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use std::fs;
use std::path::Path;

use crate::util::{RtError, RtResult};

/// Ed25519 PKCS8 私钥 DER 前缀（16 字节）。
const PRIV_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// Ed25519 SubjectPublicKeyInfo DER 前缀（12 字节）。
const PUB_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn signing_err(msg: impl Into<String>) -> RtError {
    RtError::new("E_SIGNING", msg)
}

/// 把 DER 编码成 PEM：base64 每行 64 字符，头尾各一行。
fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = String::new();
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        // base64 输出纯 ASCII，from_utf8 必然成功
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// 解析 PEM：去掉头尾行与空白，base64 解码，取末 32 字节。
fn parse_pem_key(pem: &str) -> Option<[u8; 32]> {
    let mut b64 = String::new();
    for line in pem.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("-----") || t.contains("-----") {
            continue;
        }
        b64.push_str(t);
    }
    if b64.is_empty() {
        return None;
    }
    let decoded = STANDARD.decode(b64.as_bytes()).ok()?;
    if decoded.len() < 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded[decoded.len() - 32..]);
    Some(key)
}

/// 生成 PKCS8 私钥 + SubjectPublicKeyInfo 公钥，返回 (私钥路径, 公钥路径)。
pub fn generate_keypair(outdir: &str) -> RtResult<(String, String)> {
    let dir = Path::new(outdir);
    fs::create_dir_all(dir)?;

    let signing_key = SigningKey::generate(&mut rand_core::OsRng);
    let verifying_key = signing_key.verifying_key();

    let mut priv_der = Vec::with_capacity(PRIV_PREFIX.len() + 32);
    priv_der.extend_from_slice(&PRIV_PREFIX);
    priv_der.extend_from_slice(&signing_key.to_bytes());

    let mut pub_der = Vec::with_capacity(PUB_PREFIX.len() + 32);
    pub_der.extend_from_slice(&PUB_PREFIX);
    pub_der.extend_from_slice(&verifying_key.to_bytes());

    let priv_pem = pem_encode("PRIVATE KEY", &priv_der);
    let pub_pem = pem_encode("PUBLIC KEY", &pub_der);

    let priv_path = dir.join("private.pem");
    let pub_path = dir.join("public.pem");
    fs::write(&priv_path, priv_pem.as_bytes())?;
    fs::write(&pub_path, pub_pem.as_bytes())?;

    Ok((
        priv_path.to_string_lossy().into_owned(),
        pub_path.to_string_lossy().into_owned(),
    ))
}

/// 读取私钥 PEM 文本。
pub fn load_private_pem(path: &str) -> RtResult<String> {
    if !Path::new(path).is_file() {
        return Err(signing_err(format!("私钥不存在: {path}")));
    }
    fs::read_to_string(path).map_err(|e| signing_err(e.to_string()))
}

/// 读取公钥 PEM 文本。
pub fn load_public_pem(path: &str) -> RtResult<String> {
    if !Path::new(path).is_file() {
        return Err(signing_err(format!("公钥不存在: {path}")));
    }
    fs::read_to_string(path).map_err(|e| signing_err(e.to_string()))
}

/// 对 canonical 字节串签名，返回标准 base64。
pub fn sign(data: &[u8], priv_pem: &str) -> RtResult<String> {
    let seed = parse_pem_key(priv_pem).ok_or_else(|| signing_err("私钥 PEM 解析失败"))?;
    let key = SigningKey::from_bytes(&seed);
    let sig: Signature = key.sign(data);
    Ok(STANDARD.encode(sig.to_bytes()))
}

/// 验签。任何异常都视为失败，不向上泄漏细节。
pub fn verify(data: &[u8], sig_b64: &str, pub_pem: &str) -> bool {
    let key_bytes = match parse_pem_key(pub_pem) {
        Some(k) => k,
        None => return false,
    };
    let verifying_key = match VerifyingKey::from_bytes(&key_bytes) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let cleaned: String = sig_b64.chars().filter(|c| !c.is_whitespace()).collect();
    let sig_bytes = match STANDARD.decode(cleaned.as_bytes()) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let sig = match Signature::from_slice(&sig_bytes) {
        Ok(s) => s,
        Err(_) => return false,
    };
    verifying_key.verify_strict(data, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "sbox-signing-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            n
        ));
        fs::create_dir_all(&d).expect("创建测试目录");
        d
    }

    #[test]
    fn keygen_pem_shape_and_sign_verify() {
        let dir = tmp_dir("kg");
        let dir_s = dir.to_string_lossy().to_string();
        let (priv_path, pub_path) = generate_keypair(&dir_s).expect("生成密钥对");
        assert!(Path::new(&priv_path).is_file());
        assert!(Path::new(&pub_path).is_file());

        let priv_pem = load_private_pem(&priv_path).expect("读私钥");
        let pub_pem = load_public_pem(&pub_path).expect("读公钥");
        assert!(priv_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(priv_pem.ends_with("-----END PRIVATE KEY-----\n"));
        assert!(pub_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pub_pem.ends_with("-----END PUBLIC KEY-----\n"));
        for line in priv_pem.lines().filter(|l| !l.starts_with("-----")) {
            assert!(line.len() <= 64, "PEM 行宽应 <= 64");
        }

        // DER 前缀核对
        let priv_b64: String = priv_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let priv_der = STANDARD.decode(priv_b64.as_bytes()).unwrap();
        assert_eq!(&priv_der[..PRIV_PREFIX.len()], &PRIV_PREFIX[..]);
        assert_eq!(priv_der.len(), PRIV_PREFIX.len() + 32);
        let pub_b64: String = pub_pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let pub_der = STANDARD.decode(pub_b64.as_bytes()).unwrap();
        assert_eq!(&pub_der[..PUB_PREFIX.len()], &PUB_PREFIX[..]);
        assert_eq!(pub_der.len(), PUB_PREFIX.len() + 32);

        let data = b"manifest:abc\nmain.js:deadbeef:3";
        let sig = sign(data, &priv_pem).expect("签名");
        assert!(verify(data, &sig, &pub_pem));
        assert!(!verify(b"tampered", &sig, &pub_pem));
        assert!(!verify(data, "not-base64!!!", &pub_pem));
        assert!(!verify(data, &sig, "not a pem"));

        // 错误公钥 -> false
        let dir2 = tmp_dir("kg2");
        let dir2_s = dir2.to_string_lossy().to_string();
        let (_p2, pub2) = generate_keypair(&dir2_s).expect("生成第二对密钥");
        let other_pub = load_public_pem(&pub2).expect("读第二公钥");
        assert!(!verify(data, &sig, &other_pub));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn load_missing_pem_errors() {
        let missing = std::env::temp_dir()
            .join("sbox-signing-definitely-missing-xyz")
            .to_string_lossy()
            .to_string();
        let e = load_private_pem(&missing).unwrap_err();
        assert_eq!(e.code, "E_SIGNING");
        let e = load_public_pem(&missing).unwrap_err();
        assert_eq!(e.code, "E_SIGNING");
    }
}
