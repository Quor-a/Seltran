//! vmfb —— guest 侧的「显示输出」程序（Seltran VM / gVisor）。
//!
//! 本文件是 `tools/vmfb/main.go`（Go，依赖运行时 GC）的 Rust 2024 重写版：
//! 无 GC、无运行时、无 C 依赖（仅 std + libc + 纯 Rust 的 flate2/miniz_oxide）。
//! 协议与行为与 Go 版逐项对应：
//!
//!   stdout：`@VMFB <width> <height> <byteLen>\n` + `<byteLen 字节 PNG>`，其余行是日志。
//!   stdin ：`T <x> <y>` 触摸点（guest 坐标）；`Q` 退出。
//!
//! 两种运行形态：
//!   1. 存在 `$ANDROID_ROOT/bin/init`（或 `/seltran/guest-init`）→ 作为 PID 1 拉起 Android init，
//!      把 init 输出抓下来画到屏幕上（Android 启动控制台）；
//!   2. 没有 Android 根 → 静态信息画面（Alpine 验证用）。
//!
//! 与 Go 版的语义细节（不得改）：
//!   * 每 80ms 一帧（ticker），先画后编码再写真；
//!   * 非 Android：gradient 背景、时钟 `HH:MM`（本地时区）、标题/OS/内核、呼吸圆环；
//!   * Android：黑底 + 顶绿条 + 标题 + `PID1 VMFB > bootState` + 日志尾部 74 行（每行 10px）；
//!   * `guestOSName` 依次读 `$ANDROID_ROOT/build.prop`（ANDROID x API y）、
//!     `/etc/os-release`（PRETTY_NAME 去引号大写）、`/etc/alpine-release`（ALPINE x）、否则 LINUX；
//!   * `guestKernel` 走 `uname(2)` 的 sysname + release；
//!   * `probeBinder` 打开 `/dev/binder` + `BINDER_VERSION` ioctl（0xc0046209）；
//!   * 60 字节 / 74 字节截断、日志环形缓冲 200 行、`(N LINES SCROLLED OFF)` 提示。

use std::collections::VecDeque;
use std::ffi::CStr;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::fd::FromRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use flate2::write::ZlibEncoder;
use flate2::Compression;

const DEFAULT_W: i32 = 480;
const DEFAULT_H: i32 = 854;

// ──────────────────────────────────────────────────────────────
// 5x7 点阵字模（与 Go 版逐位相同）
// ──────────────────────────────────────────────────────────────
const GLYPHS: &[(char, [u8; 7])] = &[
    ('A', [0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001]),
    ('B', [0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110]),
    ('C', [0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110]),
    ('D', [0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110]),
    ('E', [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111]),
    ('F', [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000]),
    ('G', [0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01111]),
    ('H', [0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001]),
    ('I', [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b11111]),
    ('J', [0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100]),
    ('K', [0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001]),
    ('L', [0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111]),
    ('M', [0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001]),
    ('N', [0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001]),
    ('O', [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110]),
    ('P', [0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000]),
    ('Q', [0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101]),
    ('R', [0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001]),
    ('S', [0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110]),
    ('T', [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100]),
    ('U', [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110]),
    ('V', [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100]),
    ('W', [0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001]),
    ('X', [0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001]),
    ('Y', [0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100]),
    ('Z', [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111]),
    ('0', [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110]),
    ('1', [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110]),
    ('2', [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111]),
    ('3', [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110]),
    ('4', [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010]),
    ('5', [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110]),
    ('6', [0b00110, 0b01000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110]),
    ('7', [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000]),
    ('8', [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110]),
    ('9', [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b01100]),
    (':', [0b00000, 0b00110, 0b00110, 0b00000, 0b00110, 0b00110, 0b00000]),
    ('.', [0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00110, 0b00110]),
    ('-', [0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000]),
    ('/', [0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000]),
    ('%', [0b11001, 0b11010, 0b00100, 0b00100, 0b01000, 0b01011, 0b10011]),
    ('[', [0b01110, 0b01000, 0b01000, 0b01000, 0b01000, 0b01000, 0b01110]),
    (']', [0b01110, 0b00010, 0b00010, 0b00010, 0b00010, 0b00010, 0b01110]),
    ('(', [0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010]),
    (')', [0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000]),
    ('_', [0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111]),
    ('>', [0b10000, 0b01000, 0b00100, 0b00010, 0b00100, 0b01000, 0b10000]),
    ('<', [0b00001, 0b00010, 0b00100, 0b01000, 0b00100, 0b00010, 0b00001]),
    ('=', [0b00000, 0b00000, 0b11111, 0b00000, 0b11111, 0b00000, 0b00000]),
    ('+', [0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000]),
    (',', [0b00000, 0b00000, 0b00000, 0b00000, 0b00110, 0b00110, 0b01100]),
    ('*', [0b00000, 0b10101, 0b01110, 0b11111, 0b01110, 0b10101, 0b00000]),
    ('!', [0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00000, 0b00100]),
    ('?', [0b01110, 0b10001, 0b00001, 0b00110, 0b00100, 0b00000, 0b00100]),
    ('#', [0b01010, 0b01010, 0b11111, 0b01010, 0b11111, 0b01010, 0b01010]),
    ('@', [0b01110, 0b10001, 0b10111, 0b10101, 0b10111, 0b10000, 0b01110]),
    ('$', [0b00100, 0b01111, 0b10100, 0b01110, 0b00101, 0b11110, 0b00100]),
    ('|', [0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100]),
    ('\'', [0b00100, 0b00100, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000]),
    ('"', [0b01010, 0b01010, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000]),
    (';', [0b00000, 0b00110, 0b00110, 0b00000, 0b00110, 0b00110, 0b01100]),
];

fn glyph(ch: char) -> Option<[u8; 7]> {
    GLYPHS.iter().find(|(c, _)| *c == ch).map(|(_, g)| *g)
}

// ──────────────────────────────────────────────────────────────
// 画布
// ──────────────────────────────────────────────────────────────
struct Canvas {
    w: i32,
    h: i32,
    buf: Vec<u8>,
}

impl Canvas {
    fn new(w: i32, h: i32) -> Self {
        Canvas { w, h, buf: vec![0u8; (w as usize) * (h as usize) * 4] }
    }

    #[inline]
    fn px(&mut self, x: i32, y: i32, r: u8, g: u8, b: u8) {
        if x < 0 || y < 0 || x >= self.w || y >= self.h {
            return;
        }
        let i = ((y * self.w + x) * 4) as usize;
        self.buf[i] = r;
        self.buf[i + 1] = g;
        self.buf[i + 2] = b;
        self.buf[i + 3] = 255;
    }

    fn fill(&mut self, r: u8, g: u8, b: u8) {
        for chunk in self.buf.chunks_exact_mut(4) {
            chunk[0] = r;
            chunk[1] = g;
            chunk[2] = b;
            chunk[3] = 255;
        }
    }

    fn gradient(&mut self) {
        let h = self.h;
        let w = self.w;
        for y in 0..h {
            // Go: t := float64(y) / float64(h-1)
            let t = y as f64 / (h - 1) as f64;
            let r = (10.0 + 14.0 * (1.0 - t)) as u8;
            let g = (12.0 + 16.0 * (1.0 - t)) as u8;
            let b = (28.0 + 34.0 * (1.0 - t)) as u8;
            let stripe: u8 = if (y / 6) % 2 == 0 { 3 } else { 0 };
            for x in 0..w {
                self.px(x, y, r.wrapping_add(stripe), g.wrapping_add(stripe), b.wrapping_add(stripe));
            }
        }
    }

    fn text(&mut self, x: i32, y: i32, s: &str, scale: i32, r: u8, g: u8, b: u8) {
        let mut cx = x;
        for ch in s.to_uppercase().chars() {
            if let Some(gl) = glyph(ch) {
                for (row, bits) in gl.iter().enumerate() {
                    for col in 0..5usize {
                        if bits & (1 << (4 - col)) == 0 {
                            continue;
                        }
                        for dy in 0..scale {
                            for dx in 0..scale {
                                self.px(
                                    cx + col as i32 * scale + dx,
                                    y + row as i32 * scale + dy,
                                    r,
                                    g,
                                    b,
                                );
                            }
                        }
                    }
                }
            }
            cx += 6 * scale;
        }
    }

    fn ring(&mut self, cx: i32, cy: i32, radius: i32, thick: i32, r: u8, g: u8, b: u8) {
        if radius <= 0 {
            return;
        }
        let inner = radius - thick;
        for y in (cy - radius)..=(cy + radius) {
            for x in (cx - radius)..=(cx + radius) {
                let dx = x - cx;
                let dy = y - cy;
                let d2 = dx * dx + dy * dy;
                if d2 > radius * radius || d2 < inner * inner {
                    continue;
                }
                self.px(x, y, r, g, b);
            }
        }
    }

    fn disc(&mut self, cx: i32, cy: i32, radius: i32, r: u8, g: u8, b: u8) {
        if radius <= 0 {
            return;
        }
        for y in (cy - radius)..=(cy + radius) {
            for x in (cx - radius)..=(cx + radius) {
                let dx = x - cx;
                let dy = y - cy;
                if dx * dx + dy * dy > radius * radius {
                    continue;
                }
                self.px(x, y, r, g, b);
            }
        }
    }
}

// ──────────────────────────────────────────────────────────────
// 系统信息
// ──────────────────────────────────────────────────────────────
fn android_root() -> String {
    std::env::var("ANDROID_ROOT").unwrap_or_default()
}

fn build_prop(key: &str) -> String {
    let mut root = android_root();
    if root.is_empty() {
        root = "/system".to_string();
    }
    let Ok(text) = fs::read_to_string(format!("{root}/build.prop")) else {
        return String::new();
    };
    for line in text.split('\n') {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(&format!("{key}=")) {
            return rest.trim().to_string();
        }
    }
    String::new()
}

/// 从 guest 自己的系统信息取名字：Android 走 build.prop，Alpine 走 /etc/os-release。
fn guest_os_name() -> String {
    let v = build_prop("ro.build.version.release");
    if !v.is_empty() {
        let mut name = format!("ANDROID {v}");
        let sdk = build_prop("ro.build.version.sdk");
        if !sdk.is_empty() {
            name.push_str(&format!(" API {sdk}"));
        }
        return name;
    }
    if let Ok(text) = fs::read_to_string("/etc/os-release") {
        for line in text.split('\n') {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                let s = rest.trim_matches('"');
                if !s.is_empty() {
                    return s.to_uppercase();
                }
            }
        }
    }
    if let Ok(text) = fs::read_to_string("/etc/alpine-release") {
        return format!("ALPINE {}", text.trim());
    }
    "LINUX".to_string()
}

fn uname_field(field: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = field
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn guest_kernel() -> String {
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return "UNKNOWN".to_string();
    }
    format!("{} {}", uname_field(&u.sysname), uname_field(&u.release))
}

/// 跨 libc（musl/glibc/bionic）取上一条系统调用 errno，不直接用 `__errno_location`。
fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn errno_text(e: i32) -> String {
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            return format!("errno {e}");
        }
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

/// 直接对 /dev/binder 发 BINDER_VERSION，验证 sentry 的 binder 驱动是否在位。
fn probe_binder() -> String {
    let fd = unsafe { libc::open(c"/dev/binder".as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        let e = last_errno();
        return match e {
            libc::ENOENT => "BINDER MISSING: /dev/binder not present".to_string(),
            libc::ENODEV => "BINDER NO DRIVER: ENODEV".to_string(),
            _ => format!("BINDER OPEN FAIL: {}", errno_text(e)),
        };
    }
    const BINDER_VERSION: u64 = 0xc0046209; // _IOWR('b', 9, struct binder_version)
    let mut ver: i32 = 0;
    let rc = unsafe { libc::ioctl(fd, BINDER_VERSION as _, &mut ver as *mut i32) };
    unsafe { libc::close(fd) };
    if rc != 0 {
        let e = last_errno();
        return format!("BINDER IOCTL FAIL: {}", errno_text(e));
    }
    format!("BINDER OK proto={ver}")
}

fn has_android_init() -> bool {
    let mut root = android_root();
    if root.is_empty() {
        root = "/system".to_string();
    }
    match fs::metadata(format!("{root}/bin/init")) {
        Ok(md) => !md.is_dir(),
        Err(_) => false,
    }
}

// ──────────────────────────────────────────────────────────────
// 日志环形缓冲（200 行）
// ──────────────────────────────────────────────────────────────
struct LogState {
    lines: VecDeque<String>,
    dropped: i64,
}

struct LogBuf {
    inner: Mutex<LogState>,
    max: usize,
}

impl LogBuf {
    fn new(max: usize) -> Self {
        LogBuf { inner: Mutex::new(LogState { lines: VecDeque::new(), dropped: 0 }), max }
    }

    fn add(&self, s: &str) {
        let mut s = s.trim_end_matches(['\r', '\n', '\t', ' ']).to_string();
        if s.contains('\0') {
            s = s.replace('\0', "");
        }
        if s.is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.lines.push_back(s);
        if g.lines.len() > self.max {
            g.lines.pop_front();
            g.dropped += 1;
        }
    }

    fn tail(&self, n: usize) -> (Vec<String>, i64) {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let n = n.min(g.lines.len());
        let start = g.lines.len() - n;
        (g.lines.iter().skip(start).cloned().collect(), g.dropped)
    }
}

#[derive(Clone, Copy)]
struct ChildHandle {
    pid: i32,
}

impl ChildHandle {
    fn kill(&self) {
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
        }
    }
}

fn make_pipe() -> Option<(fs::File, fs::File)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    unsafe {
        Some((fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])))
    }
}

fn go_exit_err(status: ExitStatus) -> Option<String> {
    if status.success() {
        return None;
    }
    if let Some(code) = status.code() {
        return Some(format!("exit status {code}"));
    }
    match status.signal() {
        Some(9) => Some("signal: killed".to_string()),
        Some(15) => Some("signal: terminated".to_string()),
        Some(2) => Some("signal: interrupt".to_string()),
        Some(sig) => Some(format!("signal {sig}")),
        None => Some("exit status -1".to_string()),
    }
}

fn spawn_line_reader<R: std::io::Read + Send + 'static>(r: R, logs: Arc<LogBuf>) {
    thread::spawn(move || {
        let reader = BufReader::new(r);
        for line in reader.lines() {
            match line {
                Ok(l) => logs.add(&l),
                Err(_) => break,
            }
        }
    });
}

/// 拉起 Android init（或 /seltran/guest-init）；返回启动结果与子进程句柄。
fn boot(logs: &Arc<LogBuf>, root: &str) -> (String, Option<ChildHandle>) {
    logs.add(&format!("== {} ==", probe_binder()));

    let mut init_path = "/seltran/guest-init".to_string();
    let mut init_args: Vec<String> = vec![init_path.clone()];
    if fs::metadata(&init_path).is_err() {
        init_path = format!("{root}/bin/init");
        init_args = vec![init_path.clone(), "second_stage".to_string()];
    }

    let Some((pr, pw)) = make_pipe() else {
        return ("PIPE FAILED".to_string(), None);
    };
    let Ok(stderr_w) = pw.try_clone() else {
        return ("PIPE FAILED".to_string(), None);
    };

    let mut cmd = Command::new(&init_path);
    cmd.args(&init_args[1..])
        .env_clear()
        .env("PATH", format!("{root}/bin:{root}/xbin"))
        .env("ANDROID_ROOT", root)
        .env("ANDROID_DATA", "/data")
        .env("ANDROID_RUNTIME_ROOT", "/apex/com.android.runtime")
        .env("ANDROID_TZDATA_ROOT", "/apex/com.android.tzdata")
        .env("ANDROID_ART_ROOT", "/apex/com.android.art")
        .env("ANDROID_I18N_ROOT", "/apex/com.android.i18n")
        .env(
            "BOOTCLASSPATH",
            "/system/framework/core-oj.jar:/system/framework/core-libart.jar",
        )
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::from(pw))
        .stderr(Stdio::from(stderr_w));

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            logs.add(&format!("--- exec init failed: {e} ---"));
            let sh = run_shell(root, logs, "init exec failed");
            return ("INIT EXEC FAIL > SHELL".to_string(), sh);
        }
    };
    let pid = child.id() as i32;

    spawn_line_reader(pr, Arc::clone(logs));

    let (tx, rx) = mpsc::channel::<std::io::Result<ExitStatus>>();
    thread::spawn(move || {
        let r = child.wait();
        let _ = tx.send(r);
    });

    match rx.recv_timeout(Duration::from_millis(1500)) {
        Ok(res) => {
            let code = match &res {
                Ok(st) => st.code().unwrap_or(-1),
                Err(_) => -1,
            };
            logs.add(&format!("--- init exited early: {code} ---"));
            if let Ok(st) = res {
                if let Some(e) = go_exit_err(st) {
                    logs.add(&format!("--- {e} ---"));
                }
            }
            let sh = run_shell(root, logs, &code.to_string());
            (format!("INIT EXIT {code} > SHELL"), sh)
        }
        Err(_) => {
            logs.add(&format!("--- init still running, pid {pid} ---"));
            (format!("INIT PID {pid}"), Some(ChildHandle { pid }))
        }
    }
}

fn shell_script(root: &str) -> String {
    format!(
        r#"echo "== ANDROID USERLAND =="
echo "-- build --"
sed -n 's/^ro.build.version.release=/release=/p;s/^ro.build.version.sdk=/sdk=/p;s/^ro.build.version.security_patch=/patch=/p;s/^ro.product.device=/device=/p;s/^ro.product.cpu.abi=/abi=/p' {root}/build.prop
echo "-- uname --"
uname -a
echo "-- id --"
id
echo "-- shell --"
echo "sh=$0"
ls -l {root}/bin/sh
echo "-- toybox --"
{root}/bin/toybox --version 2>&1 || {root}/bin/toybox toybox 2>&1
echo "-- core services --"
for b in init servicemanager apexd sh toybox; do
  if [ -x {root}/bin/$b ]; then echo "  $b ok"; else echo "  $b MISSING"; fi
done
echo "-- selinux --"
cat /sys/fs/selinux/enforce 2>&1
ls {root}/etc/init/*.rc 2>/dev/null | wc -l
echo "-- done --"
"#,
        root = root
    )
}

/// 用 Android 自己的 /system/bin/sh 跑一组自检，输出上屏。
fn run_shell(root: &str, logs: &Arc<LogBuf>, why: &str) -> Option<ChildHandle> {
    let Some((pr, pw)) = make_pipe() else {
        logs.add("pipe failed");
        return None;
    };
    let Ok(stderr_w) = pw.try_clone() else {
        logs.add("pipe failed");
        return None;
    };
    let mut cmd = Command::new(format!("{root}/bin/sh"));
    cmd.arg("-c")
        .arg(shell_script(root))
        .env_clear()
        .env("PATH", format!("{root}/bin:{root}/xbin"))
        .env("ANDROID_ROOT", root)
        .env("ANDROID_DATA", "/data")
        .env("TERM", "dumb")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::from(pw))
        .stderr(Stdio::from(stderr_w));
    match cmd.spawn() {
        Ok(mut child) => {
            let pid = child.id() as i32;
            spawn_line_reader(pr, Arc::clone(logs));
            let l = Arc::clone(logs);
            let why = why.to_string();
            thread::spawn(move || {
                let _ = child.wait();
                l.add(&format!("--- shell exited ({why}) ---"));
            });
            Some(ChildHandle { pid })
        }
        Err(e) => {
            logs.add(&format!("sh exec failed: {e}"));
            None
        }
    }
}

// ──────────────────────────────────────────────────────────────
// PNG 编码（RGBA8 / filter 0 / zlib，纯 Rust 后端）
// ──────────────────────────────────────────────────────────────
struct Crc32 {
    state: u32,
}

impl Crc32 {
    fn new() -> Self {
        Crc32 { state: 0xFFFF_FFFF }
    }
    fn update(&mut self, data: &[u8]) {
        let table = crc_table();
        let mut c = self.state;
        for &b in data {
            c = table[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
        }
        self.state = c;
    }
    fn finish(self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

fn crc_table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (n, slot) in t.iter_mut().enumerate() {
            let mut c = n as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *slot = c;
        }
        t
    })
}

fn write_chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(typ);
    out.extend_from_slice(data);
    let mut crc = Crc32::new();
    crc.update(typ);
    crc.update(data);
    out.extend_from_slice(&crc.finish().to_be_bytes());
}

fn png_encode(w: i32, h: i32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    let stride = (w as usize) * 4;
    let mut raw = Vec::with_capacity((stride + 1) * h as usize);
    for y in 0..h as usize {
        raw.push(0); // filter type 0 (None)
        raw.extend_from_slice(&rgba[y * stride..(y + 1) * stride]);
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw).map_err(|e| e.to_string())?;
    let idat = enc.finish().map_err(|e| e.to_string())?;

    let mut out = Vec::with_capacity(idat.len() + 64);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&(w as u32).to_be_bytes());
    ihdr[4..8].copy_from_slice(&(h as u32).to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA
    write_chunk(&mut out, b"IHDR", &ihdr);
    write_chunk(&mut out, b"IDAT", &idat);
    write_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

// ──────────────────────────────────────────────────────────────
// 本地时间 HH:MM（Go time.Now().Format("15:04")）
// ──────────────────────────────────────────────────────────────
fn local_hm() -> String {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
    }
}

fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() > max {
        String::from_utf8_lossy(&s.as_bytes()[..max]).into_owned()
    } else {
        s.to_string()
    }
}

fn main() {
    let mut w = DEFAULT_W;
    let mut h = DEFAULT_H;
    if let Ok(v) = std::env::var("VMFB_W") {
        if let Ok(n) = v.parse::<i32>() {
            if n > 0 {
                w = n;
            }
        }
    }
    if let Ok(v) = std::env::var("VMFB_H") {
        if let Ok(n) = v.parse::<i32>() {
            if n > 0 {
                h = n;
            }
        }
    }

    let os_name = guest_os_name();
    let kernel = guest_kernel();
    let android = has_android_init();
    let root = {
        let r = android_root();
        if r.is_empty() { "/system".to_string() } else { r }
    };

    // 与 Go 版一致：启动行直接写 stdout（在 buffered writer 创建之前）
    println!("VMFB: {w}x{h} android={android}");

    let stdout = std::io::stdout();
    let mut out = BufWriter::with_capacity(1 << 20, stdout.lock());

    let touch: Arc<Mutex<(i32, i32)>> = Arc::new(Mutex::new((-1, -1)));
    let quit = Arc::new(AtomicBool::new(false));

    {
        let touch = Arc::clone(&touch);
        let quit = Arc::clone(&quit);
        thread::spawn(move || {
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let Ok(line) = line else { break };
                let line = line.trim().to_string();
                if line == "Q" {
                    quit.store(true, Ordering::SeqCst);
                    return;
                }
                if let Some(rest) = line.strip_prefix("T ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 2 {
                        if let (Ok(x), Ok(y)) =
                            (parts[0].parse::<i32>(), parts[1].parse::<i32>())
                        {
                            *touch.lock().unwrap_or_else(|p| p.into_inner()) = (x, y);
                        }
                    }
                }
            }
        });
    }

    let logs = Arc::new(LogBuf::new(200));
    let mut boot_state = "STATIC VIEW".to_string();
    let mut child: Option<ChildHandle> = None;
    if android {
        logs.add(&format!("SELTRAN: booting {os_name}"));
        logs.add("loader /system/bin/bootstrap/linker64");
        let (st, c) = boot(&logs, &root);
        boot_state = st;
        child = c;
    }

    let start = Instant::now();
    let mut frame: i64 = 0;
    let mut canvas = Canvas::new(w, h);
    let tick = Duration::from_millis(80);
    let mut next = Instant::now() + tick;

    loop {
        let now = Instant::now();
        if next > now {
            thread::sleep(next - now);
        } else if now - next > Duration::from_secs(1) {
            next = now;
        }
        next += tick;

        if quit.load(Ordering::SeqCst) {
            if let Some(c) = child {
                c.kill();
            }
            let _ = out.write_all(b"VMFB: quit\n");
            let _ = out.flush();
            return;
        }

        let (tx, ty) = *touch.lock().unwrap_or_else(|p| p.into_inner());

        if !android {
            canvas.gradient();
            for x in 0..w {
                canvas.px(x, 40, 40, 46, 70);
                canvas.px(x, 41, 40, 46, 70);
            }
            canvas.text(16, 12, &local_hm(), 2, 210, 220, 245);
            canvas.text(w - 92, 12, "GUEST", 2, 120, 190, 255);
            let title = "SELTRAN VM";
            canvas.text((w - (title.len() as i32) * 6 * 3) / 2, 132, title, 3, 235, 240, 252);
            canvas.text(
                (w - (os_name.len() as i32) * 6 * 2) / 2,
                180,
                &os_name,
                2,
                150,
                200,
                250,
            );
            canvas.text(
                (w - (kernel.len() as i32) * 6 * 1) / 2,
                208,
                &kernel,
                1,
                120,
                135,
                170,
            );
            let phase = (start.elapsed().as_millis() % 2400) as f64 / 2400.0;
            canvas.ring(w / 2, h / 2, (66.0 + 24.0 * (1.0 - phase)) as i32, 3, 80, 190, 255);
            canvas.ring(w / 2, h / 2, (52.0 + 10.0 * phase) as i32, 2, 50, 120, 180);
        } else {
            // Android 启动控制台：黑底 + 标题 + 实时日志
            canvas.fill(8, 10, 14);
            for x in 0..w {
                canvas.px(x, 0, 24, 140, 96);
                canvas.px(x, 1, 24, 140, 96);
                canvas.px(x, 2, 24, 140, 96);
            }
            canvas.text(10, 10, &os_name, 2, 120, 240, 170);
            canvas.text(10, 32, &kernel, 1, 90, 120, 140);
            let st = truncate_bytes(&boot_state, 60);
            canvas.text(10, 44, &format!("PID1 VMFB > {st}"), 1, 90, 120, 140);
            for x in 0..w {
                canvas.px(x, 56, 30, 44, 52);
            }

            let (lines, dropped) = logs.tail(74);
            let mut y = 64;
            for ln in &lines {
                let (r, g, b): (u8, u8, u8) = if ln.starts_with("---") {
                    (240, 190, 90)
                } else if ln.starts_with("SELTRAN") {
                    (80, 220, 200)
                } else if ln.starts_with("==") {
                    (120, 200, 255)
                } else {
                    (180, 196, 210)
                };
                // 74 字符 = 444px，留出右边距；行距 10px，字高 7px，不粘行。
                let ln = truncate_bytes(ln, 74);
                canvas.text(8, y, &ln, 1, r, g, b);
                y += 10;
            }
            if dropped > 0 {
                canvas.text(
                    8,
                    y,
                    &format!("({dropped} LINES SCROLLED OFF)"),
                    1,
                    90,
                    100,
                    120,
                );
            }
        }

        if tx >= 0 && ty >= 0 {
            canvas.disc(tx, ty, 16, 255, 210, 120);
            canvas.ring(tx, ty, 30, 2, 255, 190, 90);
        }
        let line = format!("UPTIME {}S  FRAME {}", start.elapsed().as_secs(), frame);
        canvas.text(8, h - 12, &line, 1, 90, 105, 135);

        let png = match png_encode(w, h, &canvas.buf) {
            Ok(p) => p,
            Err(e) => {
                let _ = writeln!(out, "VMFB: encode failed: {e}");
                let _ = out.flush();
                return;
            }
        };
        if write!(out, "@VMFB {w} {h} {}\n", png.len()).is_err() {
            return;
        }
        if out.write_all(&png).is_err() {
            return;
        }
        if out.flush().is_err() {
            return;
        }
        frame += 1;
    }
}
