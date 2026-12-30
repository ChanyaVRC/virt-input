//! Minimal hidden Win32 target window executable used by real-process E2E tests
//! (compiled for `i686-pc-windows-msvc` to verify 64-bit host -> 32-bit WoW64 injection).
//!
//! Strictly zero visible windows (`WS_POPUP` without `WS_VISIBLE`, off-screen, 20s watchdog).

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
mod win_main {
    use core::ffi::c_void;
    use core::mem::{size_of, zeroed};
    use core::ptr::{null, null_mut};
    use core::sync::atomic::{AtomicIsize, AtomicPtr, Ordering};
    use std::io::{BufRead, BufReader, Write};
    use std::time::Duration;

    type HWND = isize;
    type HINSTANCE = isize;
    type HMENU = isize;
    type WPARAM = usize;
    type LPARAM = isize;
    type LRESULT = isize;
    type UINT = u32;
    type DWORD = u32;
    type WORD = u16;
    type SHORT = i16;
    type LONG = i32;
    type BOOL = i32;
    type HRESULT = i32;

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
    const WM_CMD_INIT_DINPUT: UINT = WM_APP + 3;
    const WM_CMD_QUERY_DINPUT: UINT = WM_APP + 4;

    const DIRECTINPUT_VERSION: DWORD = 0x0800;
    const DISCL_EXCLUSIVE: DWORD = 0x0000_0001;
    const DISCL_FOREGROUND: DWORD = 0x0000_0004;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct GUID {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const IID_IDIRECTINPUT8W: GUID = GUID {
        data1: 0xBF79_8031,
        data2: 0x483A,
        data3: 0x4DA2,
        data4: [0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00],
    };

    const GUID_SYS_MOUSE: GUID = GUID {
        data1: 0x6F1D_2B60,
        data2: 0xD5A0,
        data3: 0x11CF,
        data4: [0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00],
    };

    const GUID_SYS_KEYBOARD: GUID = GUID {
        data1: 0x6F1D_2B61,
        data2: 0xD5A0,
        data3: 0x11CF,
        data4: [0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00],
    };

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
    struct DIMOUSESTATE2 {
        l_x: LONG,
        l_y: LONG,
        l_z: LONG,
        rgb_buttons: [u8; 8],
    }

    type FnXInputGetState = unsafe extern "system" fn(DWORD, *mut XINPUT_STATE) -> DWORD;
    type FnDirectInput8Create = unsafe extern "system" fn(
        HINSTANCE,
        DWORD,
        *const GUID,
        *mut *mut c_void,
        *mut c_void,
    ) -> HRESULT;
    type FnCreateDevice = unsafe extern "system" fn(
        *mut c_void,
        *const GUID,
        *mut *mut c_void,
        *mut c_void,
    ) -> HRESULT;
    type FnAcquire = unsafe extern "system" fn(*mut c_void) -> HRESULT;
    type FnPoll = unsafe extern "system" fn(*mut c_void) -> HRESULT;
    type FnSetCoop = unsafe extern "system" fn(*mut c_void, HWND, DWORD) -> HRESULT;
    type FnGetDeviceState = unsafe extern "system" fn(*mut c_void, DWORD, *mut c_void) -> HRESULT;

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
    static DI_OBJ: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static DI_KB: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static DI_MOUSE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

    fn emit_line(line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    unsafe fn vtbl_fn(com_obj: *mut c_void, index: usize) -> *mut c_void {
        // SAFETY: Standard COM vtable indirection.
        let vtbl = unsafe { *(com_obj as *const *const *mut c_void) };
        // SAFETY: Caller passes valid vtable slot for the COM interface.
        unsafe { *vtbl.add(index) }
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
                    "RESP XINPUT user={user} rc={rc} btns=0x{:04X} lt={} rt={} lx={} ly={}",
                    st.gamepad.w_buttons,
                    st.gamepad.b_left_trigger,
                    st.gamepad.b_right_trigger,
                    st.gamepad.s_thumb_lx,
                    st.gamepad.s_thumb_ly
                ));
                0
            }
            WM_CMD_INIT_DINPUT => {
                let wide: Vec<u16> = "dinput8.dll\0".encode_utf16().collect();
                // SAFETY: Loading standard Windows `dinput8.dll`.
                let hmod = unsafe { LoadLibraryW(wide.as_ptr()) };
                if hmod == 0 {
                    emit_line("RESP DINPUT_INIT ok=0");
                    return 0;
                }
                // SAFETY: Resolving `DirectInput8Create`.
                let p_create =
                    unsafe { GetProcAddress(hmod, c"DirectInput8Create".as_ptr().cast()) };
                if p_create.is_null() {
                    emit_line("RESP DINPUT_INIT ok=0");
                    return 0;
                }
                // SAFETY: Matches `DirectInput8Create` ABI.
                let f_create: FnDirectInput8Create = unsafe { core::mem::transmute(p_create) };
                // SAFETY: Current process `HINSTANCE`.
                let hinst = unsafe { GetModuleHandleW(null()) };
                let mut di: *mut c_void = null_mut();
                // SAFETY: Valid stack pointer.
                let hr_di = unsafe {
                    f_create(
                        hinst,
                        DIRECTINPUT_VERSION,
                        &IID_IDIRECTINPUT8W,
                        &mut di,
                        null_mut(),
                    )
                };
                if hr_di < 0 || di.is_null() {
                    emit_line(&format!("RESP DINPUT_INIT ok=0 hr_di={hr_di}"));
                    return 0;
                }
                DI_OBJ.store(di, Ordering::Release);
                // SAFETY: `CreateDevice` is vtable slot 3 on `IDirectInput8W`.
                let f_cd: FnCreateDevice = unsafe { core::mem::transmute(vtbl_fn(di, 3)) };
                let mut kb: *mut c_void = null_mut();
                let mut ms: *mut c_void = null_mut();
                // SAFETY: Valid COM calls.
                let hr_kb = unsafe { f_cd(di, &GUID_SYS_KEYBOARD, &mut kb, null_mut()) };
                // SAFETY: Valid COM calls.
                let hr_ms = unsafe { f_cd(di, &GUID_SYS_MOUSE, &mut ms, null_mut()) };
                if hr_kb < 0 || hr_ms < 0 || kb.is_null() || ms.is_null() {
                    emit_line(&format!(
                        "RESP DINPUT_INIT ok=0 hr_kb={hr_kb} hr_ms={hr_ms}"
                    ));
                    return 0;
                }
                DI_KB.store(kb, Ordering::Release);
                DI_MOUSE.store(ms, Ordering::Release);

                // Call SetCooperativeLevel(DISCL_FOREGROUND | DISCL_EXCLUSIVE) and Acquire()
                // SAFETY: Vtable slot 13 = SetCooperativeLevel, slot 7 = Acquire.
                let f_scl: FnSetCoop = unsafe { core::mem::transmute(vtbl_fn(kb, 13)) };
                // SAFETY: Vtable slot 7 = Acquire.
                let f_acq: FnAcquire = unsafe { core::mem::transmute(vtbl_fn(kb, 7)) };
                // SAFETY: Calling hooked COM methods.
                let hr_scl_kb = unsafe { f_scl(kb, hwnd, DISCL_FOREGROUND | DISCL_EXCLUSIVE) };
                // SAFETY: Calling hooked COM methods.
                let hr_acq_kb = unsafe { f_acq(kb) };
                // SAFETY: Calling hooked COM methods on mouse device.
                let hr_scl_ms = unsafe { f_scl(ms, hwnd, DISCL_FOREGROUND | DISCL_EXCLUSIVE) };
                // SAFETY: Calling hooked COM methods on mouse device.
                let hr_acq_ms = unsafe { f_acq(ms) };
                emit_line(&format!(
                    "RESP DINPUT_INIT ok=1 scl_kb={hr_scl_kb} acq_kb={hr_acq_kb} scl_ms={hr_scl_ms} acq_ms={hr_acq_ms}"
                ));
                0
            }
            WM_CMD_QUERY_DINPUT => {
                let kb = DI_KB.load(Ordering::Acquire);
                let ms = DI_MOUSE.load(Ordering::Acquire);
                if kb.is_null() || ms.is_null() {
                    emit_line("RESP DINPUT_STATE ok=0");
                    return 0;
                }
                // SAFETY: Slot 25 = Poll, slot 9 = GetDeviceState.
                let f_poll: FnPoll = unsafe { core::mem::transmute(vtbl_fn(kb, 25)) };
                // SAFETY: Slot 9 = GetDeviceState.
                let f_gds: FnGetDeviceState = unsafe { core::mem::transmute(vtbl_fn(kb, 9)) };
                let mut kb_buf = [0u8; 256];
                let mut ms_st = DIMOUSESTATE2::default();
                // SAFETY: Valid COM calls with exact buffer sizes.
                let hr_p = unsafe { f_poll(kb) };
                // SAFETY: Valid 256-byte keyboard buffer.
                let hr_k = unsafe { f_gds(kb, 256, kb_buf.as_mut_ptr() as *mut c_void) };
                // SAFETY: Valid 20-byte DIMOUSESTATE2 buffer.
                let hr_m = unsafe {
                    f_gds(
                        ms,
                        size_of::<DIMOUSESTATE2>() as DWORD,
                        (&mut ms_st as *mut DIMOUSESTATE2) as *mut c_void,
                    )
                };
                let w_down = i32::from((kb_buf[0x11] & 0x80) != 0);
                let rshift_down = i32::from((kb_buf[0x36] & 0x80) != 0);
                let lshift_down = i32::from((kb_buf[0x2A] & 0x80) != 0);
                let b0 = i32::from((ms_st.rgb_buttons[0] & 0x80) != 0);
                emit_line(&format!(
                    "RESP DINPUT_STATE ok=1 hr_p={hr_p} hr_k={hr_k} hr_m={hr_m} w={w_down} rshift={rshift_down} lshift={lshift_down} lx={} ly={} b0={b0}",
                    ms_st.l_x, ms_st.l_y
                ));
                0
            }
            WM_CLOSE | WM_DESTROY => {
                // SAFETY: Standard quit.
                unsafe { PostQuitMessage(0) };
                0
            }
            // SAFETY: Default WndProc.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    pub(super) fn run() {
        let class_name: Vec<u16> = "VirtInputWow64TargetWnd\0".encode_utf16().collect();
        let title: Vec<u16> = "VirtInputWow64Target\0".encode_utf16().collect();
        // SAFETY: Current executable instance handle.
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
        // SAFETY: Local class registration.
        unsafe { RegisterClassW(&wc) };

        // SAFETY: Strictly invisible off-screen popup window.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                -23_000,
                -23_000,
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
                    // SAFETY: Posting command to our own window.
                    unsafe { PostMessageW(h, WM_CMD_LOAD_XINPUT, 0, 0) };
                } else if let Some(rest) = t.strip_prefix("QUERY_XINPUT ") {
                    if let Ok(u) = rest.trim().parse::<usize>() {
                        // SAFETY: Posting command to our own window.
                        unsafe { PostMessageW(h, WM_CMD_QUERY_XINPUT, u, 0) };
                    }
                } else if t == "INIT_DINPUT" {
                    // SAFETY: Posting command to our own window.
                    unsafe { PostMessageW(h, WM_CMD_INIT_DINPUT, 0, 0) };
                } else if t == "QUERY_DINPUT" {
                    // SAFETY: Posting command to our own window.
                    unsafe { PostMessageW(h, WM_CMD_QUERY_DINPUT, 0, 0) };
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
        let bits = usize::BITS;
        emit_line(&format!("READY pid={pid} hwnd={hwnd} arch={bits}"));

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

#[cfg(windows)]
fn main() {
    win_main::run();
}

#[cfg(not(windows))]
fn main() {}
