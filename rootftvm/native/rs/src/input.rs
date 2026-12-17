use libc::*;
use libc::{c_char, c_int};
use std::mem;
use std::thread;
use std::{io::Write};
use uinput_sys::*;

use std::sync::mpsc::{ channel, Sender};
use std::sync::Mutex;
use once_cell::sync::Lazy;

use log::info;

const FF_MAX: u16 = 0x7f;

const TOUCH_DEVICE_NAME: &'static str = "vtouch";
const TOUCH_DEVICE_UNIQUE_ID: &'static str = "<vtouch 0>";

const KEY_DEVICE_NAME: &'static str = "vkey";
const KEY_DEVICE_UNIQUE_ID: &'static str = "<keyboard 0>";

#[repr(C)]
#[derive(Clone, Copy)]
struct device_info {
    name: [c_char; 80],
    driver_version: c_int,
    id: input_id,
    physical_location: [c_char; 80],
    unique_id: [c_char; 80],
    key_bitmask: [u8; (KEY_MAX as usize + 1) / 8],
    abs_bitmask: [u8; (ABS_MAX as usize + 1) / 8],
    rel_bitmask: [u8; (REL_MAX as usize + 1) / 8],
    sw_bitmask: [u8; (SW_MAX as usize + 1) / 8],
    led_bitmask: [u8; (LED_MAX as usize + 1) / 8],
    ff_bitmask: [u8; (FF_MAX as usize + 1) / 8],
    prop_bitmask: [u8; (INPUT_PROP_MAX as usize + 1) / 8],
    abs_max: [u32; ABS_CNT as usize],
    abs_min: [u32; ABS_CNT as usize],
}

unsafe fn any_as_u8_slice<T: Sized>(p: &T) -> &[u8] {
    ::std::slice::from_raw_parts((p as *const T) as *const u8, ::std::mem::size_of::<T>())
}

fn copy_to_cstr<const COUNT: usize>(data: &str, arr: &mut [u8; COUNT]) {
    let cstr = std::ffi::CString::new(data).expect("create cstring failed");
    let bytes = cstr.as_bytes_with_nul();
    let mut len = bytes.len();
    if len >= COUNT {
        len = COUNT;
    }
    arr[..len].copy_from_slice(bytes);
}

const MAX_POINTERS: usize = 5;

static INPUT_SENDER: Lazy<Mutex<Option<Sender<input_event>>>> = Lazy::new(|| { Mutex::new(None)});
static KEY_SENDER: Lazy<Mutex<Option<Sender<input_event>>>> = Lazy::new(|| { Mutex::new(None)});

pub fn start_input_system(width: i32, height: i32) {
    thread::spawn(move || {
        touch_server(width, height);
    });
    thread::spawn(|| {
        key_server();
    });
}

pub fn input_event_write(
    tx: &std::sync::mpsc::Sender<input_event>,
    kind: i32,
    code: i32,
    val: i32,
) {
    let mut tp = libc::timespec { tv_sec:0, tv_nsec: 0 };
    let _ = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut tp) };
    let tv = timeval {
        tv_sec: tp.tv_sec,
        tv_usec: tp.tv_nsec / 1000
    };

    let ev = input_event {
        kind: kind as u16,
        code: code as u16,
        value: val,
        time: tv,
    };
    let _ = tx.send(ev);
}

pub fn handle_touch_raw(action: i32, pointer_id: i32, x: f32, y: f32, pressure: f32) {
    let opt = INPUT_SENDER.lock().unwrap();
    let fd = match *opt {
        Some(ref tx) => tx,
        None => return,
    };
    static G_INPUT_MT: Lazy<Mutex<[i32; MAX_POINTERS]>> =
        Lazy::new(|| Mutex::new([0i32; MAX_POINTERS]));
    let pid = if pointer_id < 0 { 0usize } else { (pointer_id as usize) % MAX_POINTERS };
    let slot = pid as i32;
    match action {
        0 | 5 => { // ACTION_DOWN / ACTION_POINTER_DOWN
            let mut mt = G_INPUT_MT.lock().unwrap();
            mt[pid] = 1;
            let first = mt.iter().filter(|v| **v != 0).count() == 1;
            input_event_write(fd, EV_ABS, ABS_MT_SLOT, slot);
            input_event_write(fd, EV_ABS, ABS_MT_TRACKING_ID, pointer_id + 1);
            if first {
                input_event_write(fd, EV_KEY, BTN_TOUCH, 108);
                input_event_write(fd, EV_KEY, BTN_TOOL_FINGER, 108);
            }
            input_event_write(fd, EV_ABS, ABS_MT_POSITION_X, x as i32);
            input_event_write(fd, EV_ABS, ABS_MT_POSITION_Y, y as i32);
            input_event_write(fd, EV_ABS, ABS_MT_PRESSURE, pressure as i32);
            input_event_write(fd, EV_SYN, SYN_REPORT, SYN_REPORT);
        }
        2 => { // ACTION_MOVE (called once per pointer)
            let mt = G_INPUT_MT.lock().unwrap();
            if mt[pid] == 0 {
                return;
            }
            input_event_write(fd, EV_ABS, ABS_MT_SLOT, slot);
            input_event_write(fd, EV_ABS, ABS_MT_POSITION_X, x as i32);
            input_event_write(fd, EV_ABS, ABS_MT_POSITION_Y, y as i32);
            input_event_write(fd, EV_ABS, ABS_MT_PRESSURE, pressure as i32);
            input_event_write(fd, EV_SYN, SYN_REPORT, SYN_REPORT);
        }
        1 | 3 => { // ACTION_UP / ACTION_CANCEL
            let mut mt = G_INPUT_MT.lock().unwrap();
            let mut any = false;
            for i in 0..MAX_POINTERS {
                if mt[i] != 0 {
                    mt[i] = 0;
                    any = true;
                    input_event_write(fd, EV_ABS, ABS_MT_SLOT, i as i32);
                    input_event_write(fd, EV_ABS, ABS_MT_TRACKING_ID, -1);
                    input_event_write(fd, EV_SYN, SYN_REPORT, SYN_REPORT);
                }
            }
            if any {
                input_event_write(fd, EV_KEY, BTN_TOUCH, 0);
                input_event_write(fd, EV_KEY, BTN_TOOL_FINGER, 0);
                input_event_write(fd, EV_SYN, SYN_REPORT, SYN_REPORT);
            }
        }
        6 => { // ACTION_POINTER_UP
            let mut mt = G_INPUT_MT.lock().unwrap();
            if mt[pid] == 0 {
                return;
            }
            mt[pid] = 0;
            input_event_write(fd, EV_ABS, ABS_MT_SLOT, slot);
            input_event_write(fd, EV_ABS, ABS_MT_TRACKING_ID, -1);
            input_event_write(fd, EV_SYN, SYN_REPORT, SYN_REPORT);
        }
        _ => {}
    }
    let _ = pressure;
}

fn generate_touch_device(width: i32, height: i32) -> device_info {
    let iid = input_id {
        product: 0x1,
        version: 0,
        vendor: 0,
        bustype: 0,
    };

    let mut info = device_info {
        name: unsafe { mem::zeroed() },
        driver_version: 0x1,
        id: iid,
        physical_location: unsafe { mem::zeroed() },
        unique_id: unsafe { mem::zeroed() },
        key_bitmask: unsafe { mem::zeroed() },
        abs_bitmask: unsafe { mem::zeroed() },
        rel_bitmask: unsafe { mem::zeroed() },
        sw_bitmask: unsafe { mem::zeroed() },
        led_bitmask: unsafe { mem::zeroed() },
        ff_bitmask: unsafe { mem::zeroed() },
        prop_bitmask: unsafe { mem::zeroed() },
        abs_max: unsafe { mem::zeroed() },
        abs_min: unsafe { mem::zeroed() },
    };

    copy_to_cstr(TOUCH_DEVICE_NAME, &mut info.name);
    let touch_path = crate::paths::touch_path();
    copy_to_cstr(&touch_path, &mut info.physical_location);
    copy_to_cstr(TOUCH_DEVICE_UNIQUE_ID, &mut info.unique_id);

    info.prop_bitmask[0] = INPUT_PROP_BUTTONPAD as u8;

    info.abs_bitmask[ABS_RZ as usize] = 0x80;
    info.abs_bitmask[ABS_THROTTLE as usize] = 0x60;
    info.abs_bitmask[ABS_RUDDER as usize] = 0x2;

    info.abs_min[ABS_MT_POSITION_X as usize] = 0;
    info.abs_max[ABS_MT_POSITION_X as usize] = width as u32;

    info.abs_min[ABS_MT_POSITION_Y as usize] = 0;
    info.abs_max[ABS_MT_POSITION_Y as usize] = height as u32;

    info.abs_min[ABS_MT_TOUCH_MAJOR as usize] = 0;
    info.abs_min[ABS_MT_TOUCH_MINOR as usize] = 15;

    info.abs_min[ABS_MT_SLOT as usize] = 4;
    info.abs_min[ABS_MT_PRESSURE as usize] = 0;
    info.abs_max[ABS_MT_PRESSURE as usize] = 80;

    info
}

fn touch_server(width: i32, height: i32) {
    let device = generate_touch_device(width, height);
    let touch_path = crate::paths::touch_path();
    let _ = std::fs::remove_file(&touch_path);
    let listener = unix_socket::UnixListener::bind(&touch_path).unwrap();
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                info!("touch client connected!");

                let _ = stream.write_all(unsafe { any_as_u8_slice(&device) });

                let (tx, rx) = channel::<input_event>();
                *INPUT_SENDER.lock().unwrap() = Some(tx);

                thread::spawn(move || loop {
                    let ret = rx.recv();
                    if let Ok(ev) = ret {
                        let data = unsafe { any_as_u8_slice(&ev) };
                        let _ = stream.write_all(data);
                    }
                });
            }
            Err(_) => {
                info!("touch server error happened!");
                break;
            }
        }
    }

    info!("drop listener!");
}

fn generate_key_device() -> device_info {
    let mut info: device_info = unsafe { std::mem::MaybeUninit::zeroed().assume_init() };

    info.driver_version = 0x1;
    info.id.product = 0x1;

    copy_to_cstr(KEY_DEVICE_NAME, &mut info.name);
    let key_path = crate::paths::key_path();
    copy_to_cstr(&key_path, &mut info.physical_location);
    copy_to_cstr(KEY_DEVICE_UNIQUE_ID, &mut info.unique_id);

    info.key_bitmask[14] = 0x1C;
    info.key_bitmask[(KEY_HOME as usize) / 8] |= 1 << ((KEY_HOME as usize) % 8);
    info.key_bitmask[(KEY_BACK as usize) / 8] |= 1 << ((KEY_BACK as usize) % 8);

    info
}

pub fn send_key_code(keycode: i32) {
    let sender = KEY_SENDER.lock().unwrap().clone();
    if let Some(tx) = sender {
        // Android KeyEvent constants: HOME=3, BACK=4.
        let key = match keycode {
            3 => KEY_HOME,
            4 => KEY_BACK,
            _ => KEY_BACK,
        };
        input_event_write(&tx, EV_KEY, key, 1);
        input_event_write(&tx, EV_SYN, SYN_REPORT, 0);
        // Give the guest InputReader a frame to process key-down before key-up.
        std::thread::sleep(std::time::Duration::from_millis(40));
        input_event_write(&tx, EV_KEY, key, 0);
        input_event_write(&tx, EV_SYN, SYN_REPORT, 0);
        info!("sent key event keycode={} linux_key={}", keycode, key);
    } else {
        info!("key sender not connected, cannot send keycode={}", keycode);
    }
}

fn key_server() {
    let device = generate_key_device();
    let key_path = crate::paths::key_path();
    let _ = std::fs::remove_file(&key_path);
    let listener = unix_socket::UnixListener::bind(&key_path).unwrap();
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                info!("key client connected!");

                let _ = stream.write_all(unsafe { any_as_u8_slice(&device) });

                let (tx, rx) = channel::<input_event>();
                *KEY_SENDER.lock().unwrap() = Some(tx);

                thread::spawn(move || loop {
                    let ret = rx.recv();
                    if let Ok(ev) = ret {
                        let data = unsafe { any_as_u8_slice(&ev) };
                        let _ = stream.write_all(data);
                    }
                });
            }
            Err(_) => {
                info!("key server error happened!");
                break;
            }
        }
    }
}
