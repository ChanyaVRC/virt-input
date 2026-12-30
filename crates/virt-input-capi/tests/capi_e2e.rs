//! Real-process hidden-window E2E test for `virt-input-capi` (`extern "C"` FFI boundary).
//!
//! Spawns a strictly hidden off-screen Win32 target window (`CREATE_NO_WINDOW`, no `WS_VISIBLE`)
//! and drives click, UTF-8 Japanese+emoji text, isolated XInput state+vibration, error boundaries,
//! and clean detach entirely through `virt-input-capi` C-ABI functions.

#![cfg(windows)]

use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use virt_input_capi::*;
use virt_input_host::DEFAULT_HOOK_DLL_NAME;
use virt_input_protocol::{GAMEPAD_BTN_B, GAMEPAD_BTN_X, HOOK_MASK_XINPUT};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CHILD_ENV_KEY: &str = "VIRT_INPUT_CAPI_E2E_CHILD";

#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
mod hidden_child {
    use super::*;
    use core::ffi::c_void;
    use core::mem::zeroed;
    use core::ptr::{null, null_mut};
    use core::sync::atomic::{AtomicIsize, Ordering};

    type HWND = isize;
    type HINSTANCE = isize;
    type HMENU = isize;
    type WPARAM = usize;
    type LPARAM = isize;
    type LRESULT = isize;
    type UINT = u32;
    type DWORD = u32;
    type BOOL = i32;
    type SHORT = i16;
    type LONG = i32;
    type WORD = u16;

    const WS_POPUP: DWORD = 0x8000_0000;
    const WS_EX_TOOLWINDOW: DWORD = 0x0000_0080;
    const WS_EX_NOACTIVATE: DWORD = 0x0800_0000;
    const WM_DESTROY: UINT = 0x0002;
    const WM_CLOSE: UINT = 0x0010;
    const WM_QUIT: UINT = 0x0012;
    const WM_CHAR: UINT = 0x0102;
    const WM_LBUTTONDOWN: UINT = 0x0201;
    const WM_APP: UINT = 0x8000;
    const WM_CMD_LOAD_XINPUT: UINT = WM_APP + 1;
    const WM_CMD_QUERY_XINPUT: UINT = WM_APP + 2;
    const WM_CMD_SET_XINPUT_VIB: UINT = WM_APP + 3;

    #[repr(C)]
    struct POINT {
        x: LONG,
        y: LONG,
    }

    #[repr(C)]
    struct MSG {
        hwnd: HWND,
        message: UINT,
        w_param: WPARAM,
        l_param: LPARAM,
        time: DWORD,
        pt: POINT,
    }

    #[repr(C)]
    struct WNDCLASSW {
        style: UINT,
        lpfn_wnd_proc: unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: HINSTANCE,
        h_icon: isize,
        h_cursor: isize,
        hbr_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XINPUT_GAMEPAD {
        w_buttons: WORD,
        b_left_trigger: u8,
        b_right_trigger: u8,
        s_thumb_lx: SHORT,
        s_thumb_ly: SHORT,
        s_thumb_rx: SHORT,
        s_thumb_ry: SHORT,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XINPUT_STATE {
        dw_packet_number: DWORD,
        gamepad: XINPUT_GAMEPAD,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XINPUT_VIBRATION {
        w_left_motor_speed: WORD,
        w_right_motor_speed: WORD,
    }

    type FnXInputGetState = unsafe extern "system" fn(DWORD, *mut XINPUT_STATE) -> DWORD;
    type FnXInputSetState = unsafe extern "system" fn(DWORD, *mut XINPUT_VIBRATION) -> DWORD;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> HINSTANCE;
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> HINSTANCE;
        fn GetProcAddress(h_module: HINSTANCE, lp_proc_name: *const u8) -> *const c_void;
        fn GetCurrentProcessId() -> DWORD;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(lp_wnd_class: *const WNDCLASSW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: DWORD,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: DWORD,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: HWND,
            h_menu: HMENU,
            h_instance: HINSTANCE,
            lp_param: *mut c_void,
        ) -> HWND;
        fn GetMessageW(
            lp_msg: *mut MSG,
            h_wnd: HWND,
            w_msg_filter_min: UINT,
            w_msg_filter_max: UINT,
        ) -> BOOL;
        fn TranslateMessage(lp_msg: *const MSG) -> BOOL;
        fn DispatchMessageW(lp_msg: *const MSG) -> LRESULT;
        fn DefWindowProcW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
        fn PostQuitMessage(n_exit_code: i32);
        fn PostMessageW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> BOOL;
    }

    static TARGET_HWND: AtomicIsize = AtomicIsize::new(0);
    static XINPUT_MOD: AtomicIsize = AtomicIsize::new(0);

    fn emit_line(line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_LBUTTONDOWN => {
                let cx = (lparam & 0xFFFF) as u16 as i16 as i32;
                let cy = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
                emit_line(&format!("EVT LBUTTONDOWN cx={cx} cy={cy}"));
                0
            }
            WM_CHAR => {
                let unit = (wparam & 0xFFFF) as u16;
                emit_line(&format!("EVT CHAR unit=0x{unit:04X}"));
                0
            }
            WM_CMD_LOAD_XINPUT => {
                let mut hmod = XINPUT_MOD.load(Ordering::Acquire);
                if hmod == 0 {
                    for dll in ["xinput1_4.dll\0", "xinput1_3.dll\0", "xinput9_1_0.dll\0"] {
                        let wide: Vec<u16> = dll.encode_utf16().collect();
                        // SAFETY: Loading standard Windows XInput DLL.
                        let m = unsafe { LoadLibraryW(wide.as_ptr()) };
                        if m != 0 {
                            hmod = m;
                            XINPUT_MOD.store(m, Ordering::Release);
                            break;
                        }
                    }
                }
                emit_line(&format!("RESP XINPUT_LOAD ok={}", i32::from(hmod != 0)));
                0
            }
            WM_CMD_QUERY_XINPUT => {
                let user = wparam as DWORD;
                let hmod = XINPUT_MOD.load(Ordering::Acquire);
                if hmod == 0 {
                    emit_line(&format!("RESP XINPUT user={user} rc=999999"));
                    return 0;
                }
                // SAFETY: Resolving `XInputGetState`.
                let p_get = unsafe { GetProcAddress(hmod, c"XInputGetState".as_ptr().cast()) };
                if p_get.is_null() {
                    emit_line(&format!("RESP XINPUT user={user} rc=999998"));
                    return 0;
                }
                // SAFETY: Matches `XInputGetState` ABI.
                let f_get: FnXInputGetState = unsafe { core::mem::transmute(p_get) };
                let mut st = XINPUT_STATE::default();
                // SAFETY: Valid stack struct.
                let rc = unsafe { f_get(user, &mut st) };
                emit_line(&format!(
                    "RESP XINPUT user={user} rc={rc} btns=0x{:04X} lt={} rt={} lx={} ly={} rx={} ry={}",
                    st.gamepad.w_buttons,
                    st.gamepad.b_left_trigger,
                    st.gamepad.b_right_trigger,
                    st.gamepad.s_thumb_lx,
                    st.gamepad.s_thumb_ly,
                    st.gamepad.s_thumb_rx,
                    st.gamepad.s_thumb_ry
                ));
                0
            }
            WM_CMD_SET_XINPUT_VIB => {
                let user = wparam as DWORD;
                let left = (lparam as usize & 0xFFFF) as WORD;
                let right = ((lparam as usize >> 16) & 0xFFFF) as WORD;
                let hmod = XINPUT_MOD.load(Ordering::Acquire);
                if hmod == 0 {
                    emit_line(&format!("RESP XINPUT_VIB user={user} rc=999999"));
                    return 0;
                }
                // SAFETY: Resolving `XInputSetState`.
                let p_set = unsafe { GetProcAddress(hmod, c"XInputSetState".as_ptr().cast()) };
                if p_set.is_null() {
                    emit_line(&format!("RESP XINPUT_VIB user={user} rc=999998"));
                    return 0;
                }
                // SAFETY: Matches `XInputSetState` ABI.
                let f_set: FnXInputSetState = unsafe { core::mem::transmute(p_set) };
                let mut vib = XINPUT_VIBRATION {
                    w_left_motor_speed: left,
                    w_right_motor_speed: right,
                };
                // SAFETY: Valid stack struct.
                let rc = unsafe { f_set(user, &mut vib) };
                emit_line(&format!("RESP XINPUT_VIB user={user} rc={rc}"));
                0
            }
            WM_CLOSE | WM_DESTROY => {
                // SAFETY: Standard exit.
                unsafe { PostQuitMessage(0) };
                0
            }
            // SAFETY: Default WndProc.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    pub fn run_loop() {
        let class_name: Vec<u16> = "VirtInputCapiE2EWnd\0".encode_utf16().collect();
        let title: Vec<u16> = "VirtInputCapiE2ETarget\0".encode_utf16().collect();
        // SAFETY: Current process module handle.
        let h_inst = unsafe { GetModuleHandleW(null()) };
        let wc = WNDCLASSW {
            style: 0,
            lpfn_wnd_proc: wndproc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: h_inst,
            h_icon: 0,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: class_name.as_ptr(),
        };
        // SAFETY: Register local class.
        unsafe { RegisterClassW(&wc) };

        // SAFETY: Strictly invisible off-screen popup window.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                -22_000,
                -22_000,
                640,
                480,
                0,
                0,
                h_inst,
                null_mut(),
            )
        };
        assert_ne!(hwnd, 0);
        TARGET_HWND.store(hwnd, Ordering::Release);

        std::thread::spawn(move || {
            let reader = BufReader::new(std::io::stdin());
            for line in reader.lines().map_while(Result::ok) {
                let h = TARGET_HWND.load(Ordering::Acquire);
                if h == 0 {
                    break;
                }
                let t = line.trim();
                if t == "LOAD_XINPUT" {
                    // SAFETY: Custom command posted to our own window.
                    unsafe { PostMessageW(h, WM_CMD_LOAD_XINPUT, 0, 0) };
                } else if let Some(rest) = t.strip_prefix("QUERY_XINPUT ") {
                    if let Ok(u) = rest.trim().parse::<usize>() {
                        // SAFETY: Custom command posted to our own window.
                        unsafe { PostMessageW(h, WM_CMD_QUERY_XINPUT, u, 0) };
                    }
                } else if let Some(rest) = t.strip_prefix("SET_XINPUT_VIB ") {
                    let nums: Vec<usize> = rest
                        .split_whitespace()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    if nums.len() == 3 {
                        let packed = (nums[1] & 0xFFFF) | ((nums[2] & 0xFFFF) << 16);
                        // SAFETY: Custom command posted to our own window.
                        unsafe { PostMessageW(h, WM_CMD_SET_XINPUT_VIB, nums[0], packed as isize) };
                    }
                } else if t == "QUIT" {
                    break;
                }
            }
            let h = TARGET_HWND.load(Ordering::Acquire);
            if h != 0 {
                // SAFETY: Closing our own window.
                unsafe {
                    PostMessageW(h, WM_CLOSE, 0, 0);
                    PostMessageW(h, WM_QUIT, 0, 0);
                }
            }
        });
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(20));
            std::process::exit(0);
        });

        // SAFETY: Current process ID.
        let pid = unsafe { GetCurrentProcessId() };
        emit_line(&format!("READY pid={pid} hwnd={hwnd}"));

        // SAFETY: Standard message loop.
        let mut msg: MSG = unsafe { zeroed() };
        while unsafe { GetMessageW(&mut msg, 0, 0, 0) } > 0 {
            // SAFETY: Standard message dispatch.
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

#[test]
fn hidden_capi_target_child() {
    if std::env::var(CHILD_ENV_KEY).as_deref() == Ok("1") {
        hidden_child::run_loop();
    }
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn find_matching_hook_dll() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        for dir in exe.ancestors().skip(1).take(6) {
            let dll = dir.join(DEFAULT_HOOK_DLL_NAME);
            if dll.is_file() {
                return dll;
            }
        }
    }
    virt_input_host::resolve_dll_path(None).expect("virt_input_hook.dll must exist")
}

fn read_last_error() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is valid for 256 bytes.
    let _ = unsafe { virt_input_last_error(buf.as_mut_ptr().cast(), buf.len()) };
    CStr::from_bytes_until_nul(&buf)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

#[test]
fn capi_real_process_e2e_attach_text_click_gamepad_and_error_guards() {
    let test_exe = std::env::current_exe().expect("current test exe");
    let mut target_child = Command::new(test_exe)
        .args(["--exact", "hidden_capi_target_child", "--nocapture"])
        .env(CHILD_ENV_KEY, "1")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hidden target");

    let target_stdout = target_child.stdout.take().expect("target stdout");
    let (target_tx, target_rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(target_stdout).lines().map_while(Result::ok) {
            let _ = target_tx.send(line);
        }
    });
    let mut target_guard = ChildGuard {
        child: target_child,
    };

    let mut pid = 0u32;
    let mut hwnd = 0u64;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(line) = target_rx.recv_timeout(Duration::from_millis(50))
            && let Some(rest) = line.strip_prefix("READY ")
        {
            for tok in rest.split_whitespace() {
                if let Some(v) = tok.strip_prefix("pid=") {
                    pid = v.parse().expect("pid");
                } else if let Some(v) = tok.strip_prefix("hwnd=") {
                    hwnd = v.parse::<isize>().expect("hwnd") as u64;
                }
            }
            break;
        }
    }
    assert!(pid != 0 && hwnd != 0, "target failed to start");

    let dll_cstr = CString::new(find_matching_hook_dll().to_str().expect("utf8 dll path"))
        .expect("CString dll path");
    let mut opts = virt_input_default_attach_options(pid, hwnd);
    opts.dll_path_utf8 = dll_cstr.as_ptr();
    opts.guard_policy = VIRT_INPUT_POLICY_TARGET_ONLY;
    opts.timing_profile = VIRT_INPUT_TIMING_DESKTOP_UI;
    opts.coord_space = VIRT_INPUT_COORD_CLIENT;

    let mut handle: *mut VirtInputHandle = std::ptr::null_mut();
    // SAFETY: `opts` and `handle` are valid stack variables.
    let rc = unsafe { virt_input_attach(&opts, &mut handle) };
    assert_eq!(rc, VIRT_INPUT_OK, "attach error: {}", read_last_error());
    assert!(!handle.is_null());

    // 1. Check status via C-ABI
    let mut st = VirtInputCStatus {
        struct_size: std::mem::size_of::<VirtInputCStatus>() as u32,
        ..Default::default()
    };
    // SAFETY: Valid handle and initialized `st`.
    assert_eq!(
        unsafe { virt_input_get_status(handle, &mut st) },
        VIRT_INPUT_OK
    );
    assert_eq!(st.attached, 1);
    assert_eq!(st.active, 1);
    assert_eq!(st.wndproc_subclassed, 1);
    assert_eq!(st.pid, pid);

    // 2. Click & UTF-8 Japanese+emoji text
    // SAFETY: Valid handle.
    assert_eq!(
        unsafe { virt_input_send_mouse_click(handle, 160, 110, VIRT_INPUT_BTN_LEFT) },
        VIRT_INPUT_OK
    );
    let sample_text = "CAPI日本語😀";
    // SAFETY: Valid handle and UTF-8 slice pointer/length.
    assert_eq!(
        unsafe {
            virt_input_send_text_utf8(handle, sample_text.as_ptr().cast(), sample_text.len())
        },
        VIRT_INPUT_OK
    );

    // 3. Error boundary checks: invalid UTF-8 and out-of-range gamepad slot
    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x80];
    // SAFETY: Valid handle and byte slice pointer/length.
    assert_eq!(
        unsafe { virt_input_send_text_utf8(handle, bad_utf8.as_ptr().cast(), bad_utf8.len()) },
        VIRT_INPUT_ERR_INVALID_UTF8
    );
    assert!(read_last_error().contains("UTF-8"));

    let bad_gp = VirtInputGamepadState::default();
    // SAFETY: Valid handle and stack struct.
    assert_eq!(
        unsafe { virt_input_set_gamepad_state(handle, 9, &bad_gp) },
        VIRT_INPUT_ERR_RUNTIME
    );
    assert!(read_last_error().contains("invalid XInput controller user_index"));

    // 4. Load XInput inside target, wait for HOOK_MASK_XINPUT, test state + vibration via C-ABI
    {
        let t_in = target_guard.child.stdin.as_mut().expect("target stdin");
        writeln!(t_in, "LOAD_XINPUT").expect("write LOAD_XINPUT");
        t_in.flush().expect("flush");
    }
    let mut observed: Vec<String> = Vec::new();
    let wait_target = |observed: &mut Vec<String>,
                       timeout: Duration,
                       pred: &dyn Fn(&str) -> bool|
     -> Option<String> {
        if let Some(hit) = observed.iter().find(|l| pred(l)) {
            return Some(hit.clone());
        }
        let until = Instant::now() + timeout;
        while Instant::now() < until {
            if let Ok(line) = target_rx.recv_timeout(Duration::from_millis(40)) {
                let matched = pred(&line);
                observed.push(line.clone());
                if matched {
                    return Some(line);
                }
            }
        }
        None
    };

    assert!(
        wait_target(&mut observed, Duration::from_secs(3), &|l| {
            l == "RESP XINPUT_LOAD ok=1"
        })
        .is_some(),
        "target failed to load XInput"
    );
    assert!(
        wait_target(&mut observed, Duration::from_secs(3), &|l| {
            l == "EVT LBUTTONDOWN cx=160 cy=110"
        })
        .is_some(),
        "target missed CAPI click; observed={observed:?}"
    );

    let expected_units: Vec<u16> = sample_text.encode_utf16().collect();
    let char_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < char_deadline {
        let count = observed
            .iter()
            .filter(|l| l.starts_with("EVT CHAR unit=0x"))
            .count();
        if count >= expected_units.len() {
            break;
        }
        if let Ok(line) = target_rx.recv_timeout(Duration::from_millis(40)) {
            observed.push(line);
        }
    }
    let received_units: Vec<u16> = observed
        .iter()
        .filter_map(|l| l.strip_prefix("EVT CHAR unit=0x"))
        .filter_map(|h| u16::from_str_radix(h.trim(), 16).ok())
        .collect();
    assert_eq!(
        String::from_utf16(&received_units).expect("utf16"),
        sample_text,
        "CAPI Unicode text mismatch; observed={observed:?}"
    );

    let x_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < x_deadline {
        // SAFETY: Valid handle and `st`.
        assert_eq!(
            unsafe { virt_input_get_status(handle, &mut st) },
            VIRT_INPUT_OK
        );
        if (st.hooks_installed_mask & HOOK_MASK_XINPUT) != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_ne!(st.hooks_installed_mask & HOOK_MASK_XINPUT, 0);

    let gp = VirtInputGamepadState {
        buttons: GAMEPAD_BTN_B | GAMEPAD_BTN_X,
        left_trigger: 77,
        right_trigger: 188,
        thumb_lx: -8000,
        thumb_ly: 9000,
        thumb_rx: -15000,
        thumb_ry: 15000,
    };
    // SAFETY: Valid handle and `gp`.
    assert_eq!(
        unsafe { virt_input_set_gamepad_state(handle, 0, &gp) },
        VIRT_INPUT_OK
    );

    {
        let t_in = target_guard.child.stdin.as_mut().expect("target stdin");
        writeln!(t_in, "QUERY_XINPUT 0").expect("write QUERY_XINPUT");
        writeln!(t_in, "SET_XINPUT_VIB 0 22222 33333").expect("write SET_XINPUT_VIB");
        t_in.flush().expect("flush");
    }
    let x_resp = wait_target(&mut observed, Duration::from_secs(3), &|l| {
        l.starts_with("RESP XINPUT user=0 ")
    })
    .unwrap_or_else(|| panic!("missing RESP XINPUT; observed={observed:?}"));
    let expected_btns = format!("btns=0x{:04X}", gp.buttons);
    assert!(
        x_resp.contains("rc=0 ")
            && x_resp.contains(&expected_btns)
            && x_resp.contains("lt=77 rt=188 lx=-8000 ly=9000 rx=-15000 ry=15000"),
        "unexpected XInput state via CAPI: {x_resp}"
    );
    assert!(
        wait_target(&mut observed, Duration::from_secs(3), &|l| {
            l == "RESP XINPUT_VIB user=0 rc=0"
        })
        .is_some(),
        "missing RESP XINPUT_VIB"
    );

    let mut vib = VirtInputGamepadVibration::default();
    // SAFETY: Valid handle and writable `vib`.
    assert_eq!(
        unsafe { virt_input_get_gamepad_vibration(handle, 0, &mut vib) },
        VIRT_INPUT_OK
    );
    assert_eq!(vib.left_motor_speed, 22_222);
    assert_eq!(vib.right_motor_speed, 33_333);
    assert!(vib.seq >= 1);

    // 5. Release all & detach cleanly
    // SAFETY: Valid handle.
    assert_eq!(unsafe { virt_input_release_all(handle) }, VIRT_INPUT_OK);
    // SAFETY: Valid handle; transferring ownership for free.
    assert_eq!(unsafe { virt_input_detach(handle) }, VIRT_INPUT_OK);

    drop(target_guard.child.stdin.take());
    let t_status = target_guard.child.wait().expect("wait target exit");
    assert!(t_status.success(), "target exited with {t_status}");
}
