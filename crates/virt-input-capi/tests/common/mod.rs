//! Shared hidden off-screen Win32 target window harness for `virt-input-capi` and `virt-input-cli`
//! real-process E2E tests.

#![cfg(windows)]

use core::ffi::c_void;
use core::mem::zeroed;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicIsize, Ordering};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use virt_input_host::DEFAULT_HOOK_DLL_NAME;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
mod win32_target {
    use super::*;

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
                        // SAFETY: Loading standard Windows XInput DLL by NUL-terminated UTF-16 name.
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
                // SAFETY: Resolving `XInputGetState` from loaded XInput DLL handle.
                let p_get = unsafe { GetProcAddress(hmod, c"XInputGetState".as_ptr().cast()) };
                if p_get.is_null() {
                    emit_line(&format!("RESP XINPUT user={user} rc=999998"));
                    return 0;
                }
                // SAFETY: Function pointer matches `XInputGetState` ABI.
                let f_get: FnXInputGetState = unsafe { core::mem::transmute(p_get) };
                let mut st = XINPUT_STATE::default();
                // SAFETY: Valid stack `XINPUT_STATE`.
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
                // SAFETY: Resolving `XInputSetState` from loaded XInput DLL handle.
                let p_set = unsafe { GetProcAddress(hmod, c"XInputSetState".as_ptr().cast()) };
                if p_set.is_null() {
                    emit_line(&format!("RESP XINPUT_VIB user={user} rc=999998"));
                    return 0;
                }
                // SAFETY: Function pointer matches `XInputSetState` ABI.
                let f_set: FnXInputSetState = unsafe { core::mem::transmute(p_set) };
                let mut vib = XINPUT_VIBRATION {
                    w_left_motor_speed: left,
                    w_right_motor_speed: right,
                };
                // SAFETY: Valid stack `XINPUT_VIBRATION`.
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

    pub fn run_loop(class_name: &str, title: &str, x: i32, y: i32) {
        let class_wide: Vec<u16> = class_name.encode_utf16().chain(Some(0)).collect();
        let title_wide: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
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
            lpsz_class_name: class_wide.as_ptr(),
        };
        // SAFETY: Register local window class.
        unsafe { RegisterClassW(&wc) };

        // SAFETY: Strictly invisible off-screen popup window.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                class_wide.as_ptr(),
                title_wide.as_ptr(),
                WS_POPUP,
                x,
                y,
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
                    // SAFETY: Test command posted to our own window.
                    unsafe { PostMessageW(h, WM_CMD_LOAD_XINPUT, 0, 0) };
                } else if let Some(rest) = t.strip_prefix("QUERY_XINPUT ") {
                    if let Ok(u) = rest.trim().parse::<usize>() {
                        // SAFETY: Test command posted to our own window.
                        unsafe { PostMessageW(h, WM_CMD_QUERY_XINPUT, u, 0) };
                    }
                } else if let Some(rest) = t.strip_prefix("SET_XINPUT_VIB ") {
                    let nums: Vec<usize> = rest
                        .split_whitespace()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    if nums.len() == 3 {
                        let packed = (nums[1] & 0xFFFF) | ((nums[2] & 0xFFFF) << 16);
                        // SAFETY: Test command posted to our own window.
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

        // SAFETY: Standard Win32 message loop.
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

pub fn run_hidden_child_loop(class_name: &str, title: &str, x: i32, y: i32) {
    win32_target::run_loop(class_name, title, x, y);
}

pub struct ChildGuard {
    pub child: Child,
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

pub struct TargetProcess {
    pub guard: ChildGuard,
    pub pid: u32,
    pub hwnd: isize,
    rx: mpsc::Receiver<String>,
    pub observed: Vec<String>,
}

impl TargetProcess {
    pub fn spawn(test_fn: &str, env_key: &str) -> Self {
        let test_exe = std::env::current_exe().expect("current test exe");
        let mut child = Command::new(test_exe)
            .args(["--exact", test_fn, "--nocapture"])
            .env(env_key, "1")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hidden target");

        let stdout = child.stdout.take().expect("target stdout");
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let guard = ChildGuard { child };

        let mut pid = 0u32;
        let mut hwnd = 0isize;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(line) = rx.recv_timeout(Duration::from_millis(50))
                && let Some(rest) = line.strip_prefix("READY ")
            {
                for tok in rest.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("pid=") {
                        pid = v.parse().expect("pid");
                    } else if let Some(v) = tok.strip_prefix("hwnd=") {
                        hwnd = v.parse().expect("hwnd");
                    }
                }
                break;
            }
        }
        assert!(pid != 0 && hwnd != 0, "target failed to start");

        Self {
            guard,
            pid,
            hwnd,
            rx,
            observed: Vec::new(),
        }
    }

    pub fn send(&mut self, line: &str) {
        let stdin = self.guard.child.stdin.as_mut().expect("target stdin");
        writeln!(stdin, "{line}").expect("write target stdin");
        stdin.flush().expect("flush target stdin");
    }

    pub fn wait_for(&mut self, timeout: Duration, pred: impl Fn(&str) -> bool) -> Option<String> {
        if let Some(hit) = self.observed.iter().find(|l| pred(l)) {
            return Some(hit.clone());
        }
        let until = Instant::now() + timeout;
        while Instant::now() < until {
            if let Ok(line) = self.rx.recv_timeout(Duration::from_millis(40)) {
                let matched = pred(&line);
                self.observed.push(line.clone());
                if matched {
                    return Some(line);
                }
            }
        }
        None
    }

    pub fn wait_for_text(&mut self, expected: &str, timeout: Duration) -> String {
        let expected_units = expected.encode_utf16().count();
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let count = self
                .observed
                .iter()
                .filter(|l| l.starts_with("EVT CHAR unit=0x"))
                .count();
            if count >= expected_units {
                break;
            }
            if let Ok(line) = self.rx.recv_timeout(Duration::from_millis(40)) {
                self.observed.push(line);
            }
        }
        let received_units: Vec<u16> = self
            .observed
            .iter()
            .filter_map(|l| l.strip_prefix("EVT CHAR unit=0x"))
            .filter_map(|h| u16::from_str_radix(h.trim(), 16).ok())
            .collect();
        String::from_utf16(&received_units).expect("utf16")
    }

    pub fn wait_exit(mut self) -> ExitStatus {
        drop(self.guard.child.stdin.take());
        self.guard.child.wait().expect("wait target exit")
    }
}

pub fn find_matching_hook_dll() -> PathBuf {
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
