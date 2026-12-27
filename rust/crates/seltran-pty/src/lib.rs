//! libseltran_pty.so —— shell 服务端（uid=2000 app_process）用的 PTY 会话库。
//!
//! 本文件是 `app/src/main/cpp/shellserver/seltran_pty.c` + `seltran_pty_jni.c`
//! 的 Rust 2024 重写版。**同时导出两套符号，一个不能少**：
//!
//! 1) 纯 C 接口（`seltran_pty.h`，给 host harness / dlopen / C 调用方）：
//!    `seltran_pty_open/fd/pid/rows/cols/read/write/resize/signal/status/close/probe/soname`
//! 2) JNI 接口（`com.seltran.server.PtyNative`，Android 服务端用）：
//!    `nProbe/nOpen/nRead/nWrite/nResize/nSignal/nStatus/nPid/nClose`
//!
//! 行为逐项对齐 C 版：
//!   * `open` 用 `forkpty()`；rows<=0→24、cols<=0→80；空/NULL 命令 → err="空命令" + EINVAL；
//!     forkpty 失败 → err="forkpty 失败: <strerror>" 且保留 errno。
//!   * 子进程：清空信号掩码、SIGPIPE=SIG_DFL、`TERM=xterm-256color`、`PS1="$ "`，
//!     `execv("/bin/sh", ["sh","-c",cmd,NULL])`，失败 `_exit(127)`。
//!   * 父进程：master 设 O_NONBLOCK；记录 rows/cols/reaped/exit_status。
//!   * `read`：EAGAIN/EWOULDBLOCK→-1，EIO→0（Linux 上 slave 全关等价 EOF），其余错误→-1；
//!     空指针/长度 0 → EINVAL + -1。
//!   * `write`：空指针/长度 0 → EINVAL + -1；否则返回写入字节数或 -1。
//!   * `resize`：TIOCSWINSZ 成功后更新 rows/cols 并向 `tcgetpgrp` 进程组发 SIGWINCH。
//!   * `signal`：优先向 `tcgetpgrp` 进程组 `kill(-pgrp, sig)`，失败退回 `kill(pid, sig)`。
//!   * `status`：非阻塞回收；运行中 -1；正常退出→退出码；被信号杀→128+signo。
//!   * `close`：未回收时先 SIGHUP 进程组 → WNOHANG 回收 → SIGTERM → WNOHANG → SIGKILL
//!     → 阻塞回收到位；然后关 master、释放结构体。
//!   * `probe` 返回 `0x50545931`（"PTY1"），`soname` 返回 `libseltran_pty.so.1`。
//!   * JNI `nRead/nWrite` 空数组返回 0，空句柄/空数组引用返回 -1；`nOpen` 失败返回 0。

#![allow(non_camel_case_types, non_snake_case)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;

use jni::errors::{LogErrorAndDefault, Result as JniResult};
use jni::objects::{JByteArray, JClass, JString, Reference};
use jni::sys::{jbyte, jint, jlong};
use jni::EnvUnowned;

/// 对 C 调用方保持不透明的会话结构（布局无需与 C 相同，因为调用方只拿指针）。
pub struct seltran_pty_session {
    master: c_int,
    pid: libc::pid_t,
    rows: c_int,
    cols: c_int,
    reaped: bool,
    exit_status: c_int,
}

unsafe extern "C" {
    fn forkpty(
        amaster: *mut c_int,
        name: *mut c_char,
        termp: *const libc::termios,
        winp: *const libc::winsize,
    ) -> libc::pid_t;
}

#[cfg(target_os = "android")]
#[inline]
unsafe fn errno_location() -> *mut c_int {
    unsafe { libc::__errno() }
}

#[cfg(not(target_os = "android"))]
#[inline]
unsafe fn errno_location() -> *mut c_int {
    unsafe { libc::__errno_location() }
}

#[inline]
unsafe fn set_errno(value: c_int) {
    unsafe {
        *errno_location() = value;
    }
}

#[inline]
unsafe fn get_errno() -> c_int {
    unsafe { *errno_location() }
}

/// 等价 C 版 `seterr` 里的 `strerror(errno)`。
unsafe fn strerror_text(err: c_int) -> String {
    let mut buf = [0 as c_char; 256];
    let rc = unsafe { libc::strerror_r(err, buf.as_mut_ptr(), buf.len()) };
    if rc == 0 {
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    } else {
        format!("Unknown error {err}")
    }
}

/// 等价 `snprintf(err, errsz, "%s", text)`：截断并保证 NUL 结尾。
unsafe fn write_c_string(buf: *mut c_char, cap: usize, text: &str) {
    if buf.is_null() || cap == 0 {
        return;
    }
    let bytes = text.as_bytes();
    let n = bytes.len().min(cap - 1);
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
        *buf.add(n) = 0;
    }
}

#[inline]
unsafe fn decode_status(status: c_int) -> c_int {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}

// ════════════════════════════════════════════════════════════════
// 纯 C ABI（seltran_pty.h）
// ════════════════════════════════════════════════════════════════

#[unsafe(no_mangle)]
pub extern "C" fn seltran_pty_probe() -> c_int {
    0x5054_5931
}

#[unsafe(no_mangle)]
pub extern "C" fn seltran_pty_soname() -> *const c_char {
    c"libseltran_pty.so.1".as_ptr()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_open(
    cmd: *const c_char,
    rows: c_int,
    cols: c_int,
    err: *mut c_char,
    errsz: usize,
) -> *mut seltran_pty_session {
    unsafe {
        if !err.is_null() && errsz > 0 {
            *err = 0;
        }
        if cmd.is_null() {
            write_c_string(err, errsz, "空命令");
            set_errno(libc::EINVAL);
            return ptr::null_mut();
        }

        let cmd_c = CStr::from_ptr(cmd).to_owned();
        if cmd_c.as_bytes().is_empty() {
            write_c_string(err, errsz, "空命令");
            set_errno(libc::EINVAL);
            return ptr::null_mut();
        }

        let rows = if rows <= 0 { 24 } else { rows };
        let cols = if cols <= 0 { 80 } else { cols };

        let mut ws: libc::winsize = std::mem::zeroed();
        ws.ws_row = rows as libc::c_ushort;
        ws.ws_col = cols as libc::c_ushort;

        let mut master: c_int = -1;
        let pid = forkpty(&mut master, ptr::null_mut(), ptr::null(), &ws);
        if pid < 0 {
            let e = get_errno();
            let msg = format!("forkpty 失败: {}", strerror_text(e));
            write_c_string(err, errsz, &msg);
            set_errno(e);
            return ptr::null_mut();
        }

        if pid == 0 {
            // ── 子进程 ── forkpty 已完成 setsid + TIOCSCTTY + dup2(slave,0/1/2)。
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigprocmask(libc::SIG_SETMASK, &set, ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::setenv(c"TERM".as_ptr(), c"xterm-256color".as_ptr(), 1);
            libc::setenv(c"PS1".as_ptr(), c"$ ".as_ptr(), 1);
            // 等价 execl("/bin/sh", "sh", "-c", cmd, NULL)
            let argv = [c"sh".as_ptr(), c"-c".as_ptr(), cmd_c.as_ptr(), ptr::null()];
            libc::execv(c"/bin/sh".as_ptr(), argv.as_ptr());
            // exec 失败必须 _exit，绝不能 return 回父进程逻辑。
            libc::_exit(127);
        }

        // ── 父进程 ──
        let master = master;
        let session = Box::new(seltran_pty_session {
            master,
            pid,
            rows,
            cols,
            reaped: false,
            exit_status: 0,
        });

        // master 设非阻塞：read 没数据时返回 EAGAIN，不把 transact 卡死。
        let fl = libc::fcntl(master, libc::F_GETFL, 0);
        if fl >= 0 {
            libc::fcntl(master, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }

        Box::into_raw(session)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_fd(s: *mut seltran_pty_session) -> c_int {
    if s.is_null() { -1 } else { unsafe { (*s).master } }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_pid(s: *mut seltran_pty_session) -> libc::pid_t {
    if s.is_null() {
        -1
    } else {
        unsafe { (*s).pid }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_rows(s: *mut seltran_pty_session) -> c_int {
    if s.is_null() { 0 } else { unsafe { (*s).rows } }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_cols(s: *mut seltran_pty_session) -> c_int {
    if s.is_null() { 0 } else { unsafe { (*s).cols } }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_read(
    s: *mut seltran_pty_session,
    buf: *mut c_void,
    n: usize,
) -> c_int {
    unsafe {
        if s.is_null() || buf.is_null() || n == 0 {
            set_errno(libc::EINVAL);
            return -1;
        }
        let r = libc::read((*s).master, buf, n);
        if r < 0 {
            let e = get_errno();
            // EAGAIN/EWOULDBLOCK 都不是"会话结束"；
            // Linux 上 slave 全关时 master read 返回 EIO，等价于 EOF → 0。
            if e == libc::EAGAIN || e == libc::EWOULDBLOCK {
                return -1;
            }
            if e == libc::EIO {
                return 0;
            }
            return -1;
        }
        r as c_int
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_write(
    s: *mut seltran_pty_session,
    buf: *const c_void,
    n: usize,
) -> c_int {
    unsafe {
        if s.is_null() || buf.is_null() || n == 0 {
            set_errno(libc::EINVAL);
            return -1;
        }
        let w = libc::write((*s).master, buf, n);
        if w < 0 { -1 } else { w as c_int }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_resize(
    s: *mut seltran_pty_session,
    rows: c_int,
    cols: c_int,
) -> c_int {
    unsafe {
        if s.is_null() {
            set_errno(libc::EINVAL);
            return -1;
        }
        let rows = if rows <= 0 { 24 } else { rows };
        let cols = if cols <= 0 { 80 } else { cols };
        let mut ws: libc::winsize = std::mem::zeroed();
        ws.ws_row = rows as libc::c_ushort;
        ws.ws_col = cols as libc::c_ushort;
        if libc::ioctl((*s).master, libc::TIOCSWINSZ, &ws) < 0 {
            return -1;
        }
        (*s).rows = rows;
        (*s).cols = cols;
        // 光改内核窗口大小不够，前台进程组得收到 SIGWINCH 才会重画。
        let pgrp = libc::tcgetpgrp((*s).master);
        if pgrp > 0 {
            libc::kill(-pgrp, libc::SIGWINCH);
        }
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_signal(
    s: *mut seltran_pty_session,
    sig: c_int,
) -> c_int {
    unsafe {
        if s.is_null() || sig <= 0 {
            set_errno(libc::EINVAL);
            return -1;
        }
        // 必须发给进程组（负 pid）：Ctrl-C 的语义是打断前台作业组。
        let pgrp = libc::tcgetpgrp((*s).master);
        if pgrp > 0 && libc::kill(-pgrp, sig) == 0 {
            return 0;
        }
        libc::kill((*s).pid, sig)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_status(s: *mut seltran_pty_session) -> c_int {
    unsafe {
        if s.is_null() {
            return -1;
        }
        if (*s).reaped {
            return decode_status((*s).exit_status);
        }
        let mut st: c_int = 0;
        let r = libc::waitpid((*s).pid, &mut st, libc::WNOHANG);
        if r <= 0 {
            // r == 0：仍在运行；r < 0：错误/已不存在。
            return -1;
        }
        (*s).reaped = true;
        (*s).exit_status = st;
        decode_status(st)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn seltran_pty_close(s: *mut seltran_pty_session) {
    unsafe {
        if s.is_null() {
            return;
        }
        if !(*s).reaped {
            // 先温和挂断，再给一次回收机会，最后才 KILL。
            let _ = seltran_pty_signal(s, libc::SIGHUP);
            let mut st: c_int = 0;
            let mut r = libc::waitpid((*s).pid, &mut st, libc::WNOHANG);
            if r == 0 {
                let _ = seltran_pty_signal(s, libc::SIGTERM);
                r = libc::waitpid((*s).pid, &mut st, libc::WNOHANG);
            }
            if r == 0 {
                libc::kill((*s).pid, libc::SIGKILL);
                libc::waitpid((*s).pid, &mut st, 0);
            }
        }
        if (*s).master >= 0 {
            libc::close((*s).master);
        }
        drop(Box::from_raw(s));
    }
}

// ════════════════════════════════════════════════════════════════
// JNI 包装（com.seltran.server.PtyNative）
// ════════════════════════════════════════════════════════════════

fn jstring_to_cstring(env: &mut jni::Env<'_>, value: &JString<'_>) -> JniResult<CString> {
    let chars = value.mutf8_chars(env)?;
    CString::new(chars.to_bytes())
        .map_err(|_| jni::errors::Error::NullPtr("JString 含裸 NUL"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_server_PtyNative_nProbe<'local>(
    _unowned_env: EnvUnowned<'local>,
    _cls: JClass<'local>,
) -> jint {
    seltran_pty_probe() as jint
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_server_PtyNative_nOpen<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _cls: JClass<'local>,
    cmd: JString<'local>,
    rows: jint,
    cols: jint,
) -> jlong {
    unowned_env
        .with_env(|env| -> JniResult<jlong> {
            let Ok(cmd_c) = jstring_to_cstring(env, &cmd) else {
                return Ok(0);
            };
            let mut err = [0 as c_char; 256];
            let s = unsafe {
                seltran_pty_open(
                    cmd_c.as_ptr(),
                    rows as c_int,
                    cols as c_int,
                    err.as_mut_ptr(),
                    err.len(),
                )
            };
            if s.is_null() {
                return Ok(0);
            }
            Ok(s as usize as jlong)
        })
        .resolve::<LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_server_PtyNative_nRead<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _cls: JClass<'local>,
    h: jlong,
    buf: JByteArray<'local>,
) -> jint {
    unowned_env
        .with_env(|env| -> JniResult<jint> {
            if h == 0 || buf.is_null() {
                return Ok(-1);
            }
            let n = match buf.len(env) {
                Ok(n) => n,
                Err(_) => return Ok(-1),
            };
            if n == 0 {
                return Ok(0);
            }
            let mut tmp: Vec<jbyte> = Vec::new();
            if tmp.try_reserve_exact(n).is_err() {
                return Ok(-1);
            }
            tmp.resize(n, 0);
            let r = unsafe {
                seltran_pty_read(
                    h as usize as *mut seltran_pty_session,
                    tmp.as_mut_ptr() as *mut c_void,
                    n,
                )
            };
            if r > 0 {
                let _ = buf.set_region(env, 0, &tmp[..r as usize]);
            }
            Ok(r)
        })
        .resolve::<LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_server_PtyNative_nWrite<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _cls: JClass<'local>,
    h: jlong,
    buf: JByteArray<'local>,
) -> jint {
    unowned_env
        .with_env(|env| -> JniResult<jint> {
            if h == 0 || buf.is_null() {
                return Ok(-1);
            }
            let n = match buf.len(env) {
                Ok(n) => n,
                Err(_) => return Ok(-1),
            };
            if n == 0 {
                return Ok(0);
            }
            let mut tmp: Vec<jbyte> = Vec::new();
            if tmp.try_reserve_exact(n).is_err() {
                return Ok(-1);
            }
            tmp.resize(n, 0);
            // 等价 GetByteArrayElements + Release(JNI_ABORT)：只读不写回。
            if buf.get_region(env, 0, &mut tmp).is_err() {
                return Ok(-1);
            }
            let w = unsafe {
                seltran_pty_write(
                    h as usize as *mut seltran_pty_session,
                    tmp.as_ptr() as *const c_void,
                    n,
                )
            };
            Ok(w)
        })
        .resolve::<LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_server_PtyNative_nResize<'local>(
    _unowned_env: EnvUnowned<'local>,
    _cls: JClass<'local>,
    h: jlong,
    rows: jint,
    cols: jint,
) -> jint {
    if h == 0 {
        return -1;
    }
    unsafe {
        seltran_pty_resize(
            h as usize as *mut seltran_pty_session,
            rows as c_int,
            cols as c_int,
        )
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_server_PtyNative_nSignal<'local>(
    _unowned_env: EnvUnowned<'local>,
    _cls: JClass<'local>,
    h: jlong,
    sig: jint,
) -> jint {
    if h == 0 {
        return -1;
    }
    unsafe { seltran_pty_signal(h as usize as *mut seltran_pty_session, sig as c_int) }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_server_PtyNative_nStatus<'local>(
    _unowned_env: EnvUnowned<'local>,
    _cls: JClass<'local>,
    h: jlong,
) -> jint {
    if h == 0 {
        return -1;
    }
    unsafe { seltran_pty_status(h as usize as *mut seltran_pty_session) }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_server_PtyNative_nPid<'local>(
    _unowned_env: EnvUnowned<'local>,
    _cls: JClass<'local>,
    h: jlong,
) -> jlong {
    if h == 0 {
        return -1;
    }
    unsafe { seltran_pty_pid(h as usize as *mut seltran_pty_session) as jlong }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_server_PtyNative_nClose<'local>(
    _unowned_env: EnvUnowned<'local>,
    _cls: JClass<'local>,
    h: jlong,
) {
    if h != 0 {
        unsafe { seltran_pty_close(h as usize as *mut seltran_pty_session) };
    }
}
