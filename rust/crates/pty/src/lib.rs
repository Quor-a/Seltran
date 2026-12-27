//! libpty.so —— App 进程内终端（Compose TerminalScreen）用的真 PTY JNI 封装。
//!
//! 本文件是 `app/src/main/cpp/pty.c` 的 Rust 2024 重写版，保持 JNI 符号、参数、
//! 返回值语义与 C 版逐函数对应：
//!
//! | JNI 方法（com.seltran.data.Pty$Companion / Pty） | C 导出符号 |
//! |---|---|
//! | `createSubprocess(cmdArray, envArray, workingDir)` | `..._00024Companion_createSubprocess` |
//! | `waitFor(pid)` | `..._00024Companion_waitFor` |
//! | `killGroup(pid, sig)` | `..._00024Companion_killGroup` |
//! | `waitPidTimeout(pid, timeoutMs)` | `..._00024Companion_waitPidTimeout` |
//! | `getTerminalFlags(fd)` | `..._00024Companion_getTerminalFlags` |
//! | `getAvailableBytes(fd)` | `..._00024Companion_getAvailableBytes` |
//! | `Pty.setPtyWindowSize(fd, rows, cols)` | `..._Pty_setPtyWindowSize` |
//!
//! 关键行为（与 C 版一致，不得丢）：
//!   * `forkpty` 的 termios 初值：ICRNL|IXON|IXANY / OPOST|ONLCR /
//!     ISIG|ICANON|ECHO|ECHOE|ECHOK|ECHONL|IEXTEN / CS8|CREAD；VMIN=1、VTIME=0；
//!     控制字符 VINTR=^C、VQUIT=^\、VERASE=0x7f、VKILL=^U、VEOF=^D、VSTOP=^S、
//!     VSUSP=^Z、VSTART=^Q；初始窗口 40×100。
//!   * 子进程 `chdir(workingDir)` 失败 → 记日志 + `_exit(1)`；随后
//!     `execvpe(argv[0], argv, envp)`（PATH 查找按传入 envp 语义交还 bionic），
//!     失败 → 记日志 + `_exit(1)`。
//!   * 父进程返回 `[pid, masterFd]`；`forkpty` 失败返回 null。
//!   * `waitFor` 只认 WIFEXITED，被信号杀返回 -1；`killGroup` 对负 pid 发整组信号；
//!     `waitPidTimeout` 用 WNOHANG + 20ms 轮询，返回 0/退出码、-1 错误、-2 超时仍活。
//!   * `getTerminalFlags` 位掩码 0=ICANON、1=ECHO、2=ISIG、3=IEXTEN；失败 -1。
//!   * `getAvailableBytes` 用 FIONREAD；失败 -1。
//!   * `setPtyWindowSize` 用 TIOCSWINSZ；成功 0、失败 -1。
//!
//! 所有 JNI 字符串/数组都在 fork **之前** 转成 Rust/C 内存，子进程分支只做
//! async-signal-safe 的 libc 调用，不在 fork 之后回调 JVM。

#![allow(non_snake_case)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;

use jni::errors::{LogErrorAndDefault, Result as JniResult};
use jni::objects::{JIntArray, JObject, JObjectArray, JString};
use jni::sys::jint;
use jni::EnvUnowned;

const TAG: &CStr = c"SeltranPty";
const ANDROID_LOG_ERROR: c_int = 6;
const ANDROID_LOG_DEBUG: c_int = 3;

#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_print(
        priority: c_int,
        tag: *const c_char,
        fmt: *const c_char,
        ...
    ) -> c_int;
}

// libc crate 没有在 Linux/Android 上导出 forkpty；bionic 的 libc 自 API 23 起提供。
unsafe extern "C" {
    fn forkpty(
        amaster: *mut c_int,
        name: *mut c_char,
        termp: *const libc::termios,
        winp: *const libc::winsize,
    ) -> libc::pid_t;
}

fn log_error_text(msg: &CStr) {
    unsafe {
        __android_log_print(ANDROID_LOG_ERROR, TAG.as_ptr(), c"%s".as_ptr(), msg.as_ptr());
    }
}

/// Java String → 以 NUL 结尾的 MUTF-8 C 字符串（对应 C 版 GetStringUTFChars）。
fn jstring_to_cstring(env: &mut jni::Env<'_>, value: &JString<'_>) -> JniResult<CString> {
    let chars = value.mutf8_chars(env)?;
    // JNI modified UTF-8 把 U+0000 编成 C0 80，因此字节里不会有裸 NUL。
    CString::new(chars.to_bytes())
        .map_err(|_| jni::errors::Error::NullPtr("JString 含裸 NUL"))
}

/// Java String[] → Vec<CString>（对应 C 版逐元素 GetObjectArrayElement + GetStringUTFChars）。
fn jstring_array_to_cstrings(
    env: &mut jni::Env<'_>,
    array: &JObjectArray<'_, JString<'_>>,
) -> JniResult<Vec<CString>> {
    let len = array.len(env)?;
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let elem = array.get_element(env, i)?;
        let converted = jstring_to_cstring(env, &elem);
        // get_element 产生的本地引用在 native 帧退出前都是 ART GC 的根，
        // 逐个转换后立刻 DeleteLocalRef：大参数/大环境数组也不会撑爆 512 项本地引用表，
        // 且不必把这些 Java String 一直钉到 forkpty 结束。
        env.delete_local_ref(elem);
        out.push(converted?);
    }
    Ok(out)
}

/// 取子进程环境 / 参数数组为 C 指针数组（末尾补 NULL）。
fn to_c_pointer_array(values: &[CString]) -> Vec<*const c_char> {
    let mut ptrs: Vec<*const c_char> = values.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(ptr::null());
    ptrs
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_data_Pty_00024Companion_createSubprocess<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _thiz: JObject<'local>,
    cmdarray: JObjectArray<'local, JString<'local>>,
    envarray: JObjectArray<'local, JString<'local>>,
    working_dir: JString<'local>,
) -> JIntArray<'local> {
    unowned_env
        .with_env(|env| -> JniResult<JIntArray<'local>> {
            // ① fork 之前把所有 Java 对象转成 C 内存：子进程里不再碰 JVM。
            let cwd = jstring_to_cstring(env, &working_dir)?;
            let cmd = jstring_array_to_cstrings(env, &cmdarray)?;
            let env_strings = jstring_array_to_cstrings(env, &envarray)?;
            let argv = to_c_pointer_array(&cmd);
            let envp = to_c_pointer_array(&env_strings);

            // ② termios 初值（逐字段对应 pty.c 的 memset + 赋值）。
            let mut tt: libc::termios = unsafe { std::mem::zeroed() };
            tt.c_iflag = libc::ICRNL | libc::IXON | libc::IXANY;
            tt.c_oflag = libc::OPOST | libc::ONLCR;
            tt.c_lflag = libc::ISIG
                | libc::ICANON
                | libc::ECHO
                | libc::ECHOE
                | libc::ECHOK
                | libc::ECHONL
                | libc::IEXTEN;
            tt.c_cflag = libc::CS8 | libc::CREAD;
            tt.c_cc[libc::VINTR] = (b'C' - b'@') as libc::cc_t;
            tt.c_cc[libc::VQUIT] = (b'\\' - b'@') as libc::cc_t;
            tt.c_cc[libc::VERASE] = 0x7f;
            tt.c_cc[libc::VKILL] = (b'U' - b'@') as libc::cc_t;
            tt.c_cc[libc::VEOF] = (b'D' - b'@') as libc::cc_t;
            tt.c_cc[libc::VSTOP] = (b'S' - b'@') as libc::cc_t;
            tt.c_cc[libc::VSUSP] = (b'Z' - b'@') as libc::cc_t;
            tt.c_cc[libc::VSTART] = (b'Q' - b'@') as libc::cc_t;
            tt.c_cc[libc::VMIN] = 1;
            tt.c_cc[libc::VTIME] = 0;

            // ③ 初始窗口 40×100，与 C 版一致。
            let ws = libc::winsize {
                ws_row: 40,
                ws_col: 100,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };

            let mut master_fd: c_int = -1;
            let pid = unsafe { forkpty(&mut master_fd, ptr::null_mut(), &tt, &ws) };

            if pid < 0 {
                log_error_text(c"forkpty failed");
                // Java 侧收到 null 会按 forkpty 失败处理（与 C 版 return NULL 一致）。
                return Ok(JIntArray::default());
            }

            if pid == 0 {
                // ── 子进程 ──
                // forkpty 已完成 fork + setsid + TIOCSCTTY + dup2(slave,0/1/2)。
                // 这里只做 libc 调用，不分配、不回调 JVM。
                unsafe {
                    if libc::chdir(cwd.as_ptr()) != 0 {
                        __android_log_print(
                            ANDROID_LOG_ERROR,
                            TAG.as_ptr(),
                            c"chdir to %s failed".as_ptr(),
                            cwd.as_ptr(),
                        );
                        libc::_exit(1);
                    }
                    if argv.is_empty() || argv[0].is_null() {
                        libc::_exit(1);
                    }
                    libc::execvpe(argv[0], argv.as_ptr(), envp.as_ptr());
                    __android_log_print(
                        ANDROID_LOG_ERROR,
                        TAG.as_ptr(),
                        c"execvpe failed".as_ptr(),
                    );
                    libc::_exit(1);
                }
            }

            // ── 父进程 ──
            let result = JIntArray::new(env, 2)?;
            result.set_region(env, 0, &[pid as jint, master_fd as jint])?;
            Ok(result)
        })
        .resolve::<LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_data_Pty_00024Companion_waitFor<'local>(
    _unowned_env: EnvUnowned<'local>,
    _thiz: JObject<'local>,
    pid: jint,
) -> jint {
    let mut status: c_int = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    if waited == pid && libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status) as jint
    } else {
        -1
    }
}

/// 杀整个进程组。forkpty→login_tty→setsid 使子进程成为 session/group leader，
/// pgid == pid，kill(-pid) 会同时命中 proot 及其在 Alpine 里拉起的全部 sh/子进程。
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_data_Pty_00024Companion_killGroup<'local>(
    _unowned_env: EnvUnowned<'local>,
    _thiz: JObject<'local>,
    pid: jint,
    sig: jint,
) -> jint {
    unsafe { libc::kill(-(pid as libc::pid_t), sig as c_int) as jint }
}

/// 带超时的 waitpid（WNOHANG 20ms 轮询）：0/退出码=已回收，-1=错误/已不存在，-2=超时仍活着。
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_data_Pty_00024Companion_waitPidTimeout<'local>(
    _unowned_env: EnvUnowned<'local>,
    _thiz: JObject<'local>,
    pid: jint,
    timeout_ms: jint,
) -> jint {
    let mut status: c_int = 0;
    let mut waited: jint = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid {
            return if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status) as jint
            } else {
                -1
            };
        }
        if r < 0 {
            return -1;
        }
        if timeout_ms <= 0 {
            return -2;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        waited += 20;
        if waited >= timeout_ms {
            return -2;
        }
    }
}

/// 终端属性位掩码：bit0 ICANON / bit1 ECHO / bit2 ISIG / bit3 IEXTEN；失败 -1。
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_data_Pty_00024Companion_getTerminalFlags<'local>(
    _unowned_env: EnvUnowned<'local>,
    _thiz: JObject<'local>,
    fd: jint,
) -> jint {
    let mut tt: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut tt) } != 0 {
        unsafe {
            __android_log_print(
                ANDROID_LOG_ERROR,
                TAG.as_ptr(),
                c"tcgetattr failed for fd %d".as_ptr(),
                fd,
            );
        }
        return -1;
    }

    let mut flags: jint = 0;
    if (tt.c_lflag & libc::ICANON) != 0 {
        flags |= 0x01;
    }
    if (tt.c_lflag & libc::ECHO) != 0 {
        flags |= 0x02;
    }
    if (tt.c_lflag & libc::ISIG) != 0 {
        flags |= 0x04;
    }
    if (tt.c_lflag & libc::IEXTEN) != 0 {
        flags |= 0x08;
    }

    unsafe {
        __android_log_print(
            ANDROID_LOG_DEBUG,
            TAG.as_ptr(),
            c"Terminal flags for fd %d: ICANON=%d, ECHO=%d, ISIG=%d, IEXTEN=%d".as_ptr(),
            fd,
            ((flags & 0x01) != 0) as c_int,
            ((flags & 0x02) != 0) as c_int,
            ((flags & 0x04) != 0) as c_int,
            ((flags & 0x08) != 0) as c_int,
        );
    }

    flags
}

/// 检查 PTY master 可读字节数（FIONREAD）；失败 -1。
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_data_Pty_00024Companion_getAvailableBytes<'local>(
    _unowned_env: EnvUnowned<'local>,
    _thiz: JObject<'local>,
    fd: jint,
) -> jint {
    let mut available: c_int = 0;
    if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut available) } != 0 {
        unsafe {
            __android_log_print(
                ANDROID_LOG_ERROR,
                TAG.as_ptr(),
                c"ioctl FIONREAD failed for fd %d".as_ptr(),
                fd,
            );
        }
        return -1;
    }
    available
}

/// 设置 PTY master 的窗口大小（TIOCSWINSZ）；成功 0、失败 -1。
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_seltran_data_Pty_setPtyWindowSize<'local>(
    _unowned_env: EnvUnowned<'local>,
    _thiz: JObject<'local>,
    fd: jint,
    rows: jint,
    cols: jint,
) -> jint {
    let ws = libc::winsize {
        ws_row: rows as libc::c_ushort,
        ws_col: cols as libc::c_ushort,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) } != 0 {
        unsafe {
            __android_log_print(
                ANDROID_LOG_ERROR,
                TAG.as_ptr(),
                c"ioctl TIOCSWINSZ failed for fd %d: rows=%d, cols=%d".as_ptr(),
                fd,
                rows,
                cols,
            );
        }
        return -1;
    }
    unsafe {
        __android_log_print(
            ANDROID_LOG_DEBUG,
            TAG.as_ptr(),
            c"PTY window size set to %dx%d for fd %d".as_ptr(),
            rows,
            cols,
            fd,
        );
    }
    0
}
