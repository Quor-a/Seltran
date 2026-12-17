

use once_cell::sync::Lazy;

pub fn data_dir() -> &'static str {
    static DIR: Lazy<String> = Lazy::new(|| {
        let package = std::fs::read("/proc/self/cmdline")
            .ok()
            .and_then(|bytes| {
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                let raw = String::from_utf8_lossy(&bytes[..end]).to_string();
                raw.split(':').next().map(|s| s.to_string())
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "com.seltran".to_string());

        format!("/data/data/{}", package)
    });

    DIR.as_str()
}

pub fn rootfs_dir() -> String {
    format!("{}/rootfs", data_dir())
}

pub fn log_path() -> String {
    format!("{}/log.txt", data_dir())
}

pub fn touch_path() -> String {
    format!("{}/dev/input/touch", rootfs_dir())
}

pub fn key_path() -> String {
    format!("{}/dev/input/key0", rootfs_dir())
}