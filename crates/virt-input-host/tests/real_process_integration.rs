//! Real-process hidden-window integration tests for `virt-input-host` + `virt-input-hook`.
//!
//! Guarantees:
//! - Strictly zero visible windows (`WS_POPUP` without `WS_VISIBLE`, `WS_EX_TOOLWINDOW |
//!   WS_EX_NOACTIVATE`, off-screen, `CREATE_NO_WINDOW`).
//! - Strictly zero lingering child processes (RAII `Drop` kill+wait + child watchdog timer).
//! - Verifies Phase 1 (same-PID re-attach, simultaneous multi-session) AND Phase 2A (Unicode
//!   `WM_CHAR`/surrogate pairs, `WM_SYSKEYDOWN`, `WM_MOUSEHWHEEL`, `WM_XBUTTON*`, `WM_LBUTTONDBLCLK`,
//!   `GetMessagePos`, `GetAsyncKeyState` latch, `IsWindowVisible`/`IsIconic` spoof, child-HWND
//!   routing, `ClipCursor` retention, `GetRawInputBuffer` batching, relative mouse clamping, and
//!   right-side modifier scan codes).

#![cfg(windows)]

use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use virt_input_host::{
    AntiCheatPolicy, AttachConfig, CoordSpace, DEFAULT_HOOK_DLL_NAME, GAMEPAD_BTN_A,
    GAMEPAD_BTN_DPAD_RIGHT, GAMEPAD_BTN_START, GamepadState, MouseButton, ProcessArch,
    TimingProfile, VirtInputError, VirtInputSession, detect_process_arch,
    protocol::{HOOK_MASK_DINPUT, HOOK_MASK_XINPUT},
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CHILD_ENV_KEY: &str = "VIRT_INPUT_HIDDEN_TARGET_CHILD";
const WINDOW_ORIGIN_X: i32 = -20_000;
const WINDOW_ORIGIN_Y: i32 = -20_000;

// =============================================================================
// Hidden Win32 Window Child Process Entrypoint (zero visible UI, zero popups)
// =============================================================================

#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
mod hidden_child {
    use super::*;
    use core::ffi::c_void;
    use core::mem::{size_of, zeroed};
    use core::ptr::{null, null_mut};
    use core::sync::atomic::{AtomicI32, AtomicIsize, AtomicPtr, Ordering};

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
    type HRAWINPUT = isize;

    const CS_DBLCLKS: UINT = 0x0008;
    const WS_POPUP: DWORD = 0x8000_0000;
    const WS_CHILD: DWORD = 0x4000_0000;
    const WS_EX_TOOLWINDOW: DWORD = 0x0000_0080;
    const WS_EX_NOACTIVATE: DWORD = 0x0800_0000;
    const WM_DESTROY: UINT = 0x0002;
    const WM_CLOSE: UINT = 0x0010;
    const WM_QUIT: UINT = 0x0012;
    const WM_INPUT: UINT = 0x00FF;
    const WM_KEYDOWN: UINT = 0x0100;
    const WM_KEYUP: UINT = 0x0101;
    const WM_CHAR: UINT = 0x0102;
    const WM_SYSKEYDOWN: UINT = 0x0104;
    const WM_SYSKEYUP: UINT = 0x0105;
    const WM_LBUTTONDOWN: UINT = 0x0201;
    const WM_LBUTTONUP: UINT = 0x0202;
    const WM_LBUTTONDBLCLK: UINT = 0x0203;
    const WM_XBUTTONDOWN: UINT = 0x020B;
    const WM_XBUTTONUP: UINT = 0x020C;
    const WM_MOUSEHWHEEL: UINT = 0x020E;
    const WM_APP: UINT = 0x8000;
    const WM_CMD_QUERY_VIS: UINT = WM_APP + 1;
    const WM_CMD_QUERY_LATCH: UINT = WM_APP + 2;
    const WM_CMD_CLIP_CURSOR: UINT = WM_APP + 3;
    const WM_CMD_DRAIN_RAWBUF: UINT = WM_APP + 4;
    const WM_CMD_LOAD_XINPUT: UINT = WM_APP + 5;
    const WM_CMD_QUERY_XINPUT: UINT = WM_APP + 6;
    const WM_CMD_SET_XINPUT_VIB: UINT = WM_APP + 7;
    const WM_CMD_INIT_DINPUT: UINT = WM_APP + 8;
    const WM_CMD_QUERY_DINPUT: UINT = WM_APP + 9;
    const WM_CMD_QUERY_DINPUT_DATA: UINT = WM_APP + 10;
    const WM_CMD_LOAD_DINPUT: UINT = WM_APP + 11;
    const RID_INPUT: UINT = 0x1000_0003;
    const RIM_TYPEMOUSE: DWORD = 0;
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
    #[derive(Clone, Copy, Default)]
    struct DIMOUSESTATE2 {
        l_x: LONG,
        l_y: LONG,
        l_z: LONG,
        rgb_buttons: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct DIDEVICEOBJECTDATA {
        dw_ofs: DWORD,
        dw_data: DWORD,
        dw_time_stamp: DWORD,
        dw_sequence: DWORD,
        u_app_data: usize,
    }

    type HRESULT = i32;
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
    type FnGetDeviceData =
        unsafe extern "system" fn(*mut c_void, DWORD, *mut c_void, *mut DWORD, DWORD) -> HRESULT;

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

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XINPUT_CAPABILITIES {
        typ: u8,
        sub_type: u8,
        flags: WORD,
        gamepad: XINPUT_GAMEPAD,
        vibration: XINPUT_VIBRATION,
    }

    type FnXInputGetState = unsafe extern "system" fn(DWORD, *mut XINPUT_STATE) -> DWORD;
    type FnXInputGetCapabilities =
        unsafe extern "system" fn(DWORD, DWORD, *mut XINPUT_CAPABILITIES) -> DWORD;
    type FnXInputSetState = unsafe extern "system" fn(DWORD, *mut XINPUT_VIBRATION) -> DWORD;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct POINT {
        x: LONG,
        y: LONG,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RECT {
        left: LONG,
        top: LONG,
        right: LONG,
        bottom: LONG,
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
    #[derive(Clone, Copy)]
    struct RAWINPUTHEADER {
        dw_type: DWORD,
        dw_size: DWORD,
        h_device: isize,
        w_param: WPARAM,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RAWMOUSE {
        us_flags: WORD,
        _pad: WORD,
        us_button_flags: WORD,
        us_button_data: WORD,
        ul_raw_buttons: DWORD,
        l_last_x: LONG,
        l_last_y: LONG,
        ul_extra_information: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RAWKEYBOARD {
        make_code: WORD,
        flags: WORD,
        reserved: WORD,
        vkey: WORD,
        message: UINT,
        extra_information: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union RAWINPUT_DATA {
        mouse: RAWMOUSE,
        keyboard: RAWKEYBOARD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RAWINPUT {
        header: RAWINPUTHEADER,
        data: RAWINPUT_DATA,
    }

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
        fn GetForegroundWindow() -> HWND;
        fn GetFocus() -> HWND;
        fn GetCursorPos(lp_point: *mut POINT) -> BOOL;
        fn GetMessagePos() -> DWORD;
        fn IsWindowVisible(hwnd: HWND) -> BOOL;
        fn IsIconic(hwnd: HWND) -> BOOL;
        fn ClipCursor(lp_rect: *const RECT) -> BOOL;
        fn GetClipCursor(lp_rect: *mut RECT) -> BOOL;
        fn GetAsyncKeyState(vkey: i32) -> SHORT;
        fn GetRawInputData(
            h_raw_input: HRAWINPUT,
            ui_command: UINT,
            p_data: *mut c_void,
            pcb_size: *mut UINT,
            cb_size_header: UINT,
        ) -> UINT;
        fn GetRawInputBuffer(
            p_data: *mut c_void,
            pcb_size: *mut UINT,
            cb_size_header: UINT,
        ) -> UINT;
    }

    static TARGET_HWND: AtomicIsize = AtomicIsize::new(0);
    static CHILD_CTRL_HWND: AtomicIsize = AtomicIsize::new(0);
    static XINPUT_MOD: AtomicIsize = AtomicIsize::new(0);
    static DI_OBJ: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static DI_KB: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static DI_MOUSE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static REQ_CLIP_L: AtomicI32 = AtomicI32::new(0);

    unsafe fn vtbl_fn(com_obj: *mut c_void, index: usize) -> *mut c_void {
        // SAFETY: Standard COM vtable indirection.
        let vtbl = unsafe { *(com_obj as *const *const *mut c_void) };
        // SAFETY: Caller passes valid vtable index for interface.
        unsafe { *vtbl.add(index) }
    }
    static REQ_CLIP_T: AtomicI32 = AtomicI32::new(0);
    static REQ_CLIP_R: AtomicI32 = AtomicI32::new(0);
    static REQ_CLIP_B: AtomicI32 = AtomicI32::new(0);

    fn emit_line(line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    fn unpack_pos_dword(pos: DWORD) -> (i32, i32) {
        (
            (pos & 0xFFFF) as u16 as i16 as i32,
            ((pos >> 16) & 0xFFFF) as u16 as i16 as i32,
        )
    }

    unsafe extern "system" fn secondary_wndproc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_LBUTTONDOWN => {
                let cx = (lparam & 0xFFFF) as u16 as i16 as i32;
                let cy = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
                // SAFETY: Calling standard Win32 query APIs (intercepted by injected hook DLL).
                let fg_eq = i32::from(unsafe { GetForegroundWindow() } == hwnd);
                let lbtn = i32::from((unsafe { GetAsyncKeyState(0x01) } as u16 & 0x8000) != 0);
                emit_line(&format!(
                    "EVT WND_B LBUTTONDOWN cx={cx} cy={cy} fg={fg_eq} lbtn={lbtn}"
                ));
                0
            }
            WM_CHAR => {
                let unit = (wparam & 0xFFFF) as u16;
                emit_line(&format!("EVT WND_B CHAR unit=0x{unit:04X}"));
                0
            }
            WM_KEYDOWN => {
                let vk = wparam as u32;
                // SAFETY: Standard Win32 queries intercepted by injected hook DLL.
                let fg_eq = i32::from(unsafe { GetForegroundWindow() } == hwnd);
                let raw_ks = unsafe { GetAsyncKeyState(vk as i32) } as u16;
                let down = i32::from((raw_ks & 0x8000) != 0);
                emit_line(&format!(
                    "EVT WND_B KEYDOWN vk={vk} fg={fg_eq} async={down}"
                ));
                0
            }
            WM_KEYUP => {
                let vk = wparam as u32;
                emit_line(&format!("EVT WND_B KEYUP vk={vk}"));
                0
            }
            // SAFETY: Standard default WndProc.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    unsafe extern "system" fn child_ctrl_wndproc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_LBUTTONDOWN => {
                let cx = (lparam & 0xFFFF) as u16 as i16 as i32;
                let cy = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
                // SAFETY: Calling `GetFocus` (intercepted by injected DLL).
                let focus_eq = i32::from(unsafe { GetFocus() } == hwnd);
                emit_line(&format!(
                    "EVT CHILD_LBUTTONDOWN cx={cx} cy={cy} focus_eq={focus_eq}"
                ));
                0
            }
            WM_CHAR => {
                let unit = (wparam & 0xFFFF) as u16;
                emit_line(&format!("EVT CHILD_CHAR unit=0x{unit:04X}"));
                0
            }
            // SAFETY: Standard default WndProc.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    unsafe extern "system" fn parent_wndproc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_LBUTTONDOWN => {
                let cx = (lparam & 0xFFFF) as u16 as i16 as i32;
                let cy = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
                // SAFETY: Calling standard Win32 query APIs (intercepted by injected hook DLL).
                let fg_eq = i32::from(unsafe { GetForegroundWindow() } == hwnd);
                let mut pt = POINT { x: 0, y: 0 };
                // SAFETY: Valid stack `POINT`.
                unsafe { GetCursorPos(&mut pt) };
                // SAFETY: Standard Win32 query APIs intercepted by hook DLL.
                let (mx, my) = unpack_pos_dword(unsafe { GetMessagePos() });
                let lbtn = i32::from((unsafe { GetAsyncKeyState(0x01) } as u16 & 0x8000) != 0);
                emit_line(&format!(
                    "EVT LBUTTONDOWN cx={cx} cy={cy} fg={fg_eq} cur={},{} msgpos={mx},{my} lbtn={lbtn}",
                    pt.x, pt.y
                ));
                0
            }
            WM_LBUTTONUP => {
                let cx = (lparam & 0xFFFF) as u16 as i16 as i32;
                let cy = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
                emit_line(&format!("EVT LBUTTONUP cx={cx} cy={cy}"));
                0
            }
            WM_LBUTTONDBLCLK => {
                let cx = (lparam & 0xFFFF) as u16 as i16 as i32;
                let cy = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
                // SAFETY: Calling `GetMessagePos` (intercepted by injected hook DLL).
                let (mx, my) = unpack_pos_dword(unsafe { GetMessagePos() });
                emit_line(&format!(
                    "EVT LBUTTONDBLCLK cx={cx} cy={cy} msgpos={mx},{my}"
                ));
                0
            }
            WM_XBUTTONDOWN => {
                let btn = (wparam >> 16) & 0xFFFF;
                let mk = wparam & 0xFFFF;
                emit_line(&format!("EVT XBUTTONDOWN btn={btn} mk=0x{mk:04X}"));
                1
            }
            WM_XBUTTONUP => {
                let btn = (wparam >> 16) & 0xFFFF;
                emit_line(&format!("EVT XBUTTONUP btn={btn}"));
                1
            }
            WM_MOUSEHWHEEL => {
                let delta = ((wparam >> 16) & 0xFFFF) as u16 as i16 as i32;
                emit_line(&format!("EVT HWHEEL delta={delta}"));
                0
            }
            WM_CHAR => {
                let unit = (wparam & 0xFFFF) as u16;
                emit_line(&format!("EVT CHAR unit=0x{unit:04X}"));
                0
            }
            WM_KEYDOWN => {
                let vk = wparam as u32;
                let scan = ((lparam as usize >> 16) & 0xFF) as u32;
                let ext = ((lparam as usize >> 24) & 1) as u32;
                // SAFETY: Standard Win32 queries intercepted by injected hook DLL.
                let fg_eq = i32::from(unsafe { GetForegroundWindow() } == hwnd);
                let raw_ks = unsafe { GetAsyncKeyState(vk as i32) } as u16;
                let down = i32::from((raw_ks & 0x8000) != 0);
                emit_line(&format!(
                    "EVT KEYDOWN vk={vk} scan=0x{scan:02X} ext={ext} fg={fg_eq} async={down}"
                ));
                0
            }
            WM_SYSKEYDOWN => {
                let vk = wparam as u32;
                let scan = ((lparam as usize >> 16) & 0xFF) as u32;
                emit_line(&format!("EVT SYSKEYDOWN vk={vk} scan=0x{scan:02X}"));
                0
            }
            WM_SYSKEYUP => {
                let vk = wparam as u32;
                emit_line(&format!("EVT SYSKEYUP vk={vk}"));
                0
            }
            WM_KEYUP => {
                let vk = wparam as u32;
                emit_line(&format!("EVT KEYUP vk={vk}"));
                0
            }
            WM_INPUT => {
                // SAFETY: `RAWINPUT` is plain C primitives/unions.
                let mut raw: RAWINPUT = unsafe { zeroed() };
                let mut sz = size_of::<RAWINPUT>() as UINT;
                // SAFETY: Querying synthetic or real raw input packet into stack buffer.
                let n = unsafe {
                    GetRawInputData(
                        lparam as HRAWINPUT,
                        RID_INPUT,
                        (&mut raw as *mut RAWINPUT) as *mut c_void,
                        &mut sz,
                        size_of::<RAWINPUTHEADER>() as UINT,
                    )
                };
                if n != u32::MAX {
                    emit_line(&format!("EVT RAWINPUT type={}", raw.header.dw_type));
                }
                0
            }
            WM_CMD_QUERY_VIS => {
                // SAFETY: Calling `IsWindowVisible`/`IsIconic` (intercepted by injected DLL).
                let vis = i32::from(unsafe { IsWindowVisible(hwnd) } != 0);
                let ico = i32::from(unsafe { IsIconic(hwnd) } != 0);
                emit_line(&format!("RESP VIS visible={vis} iconic={ico}"));
                0
            }
            WM_CMD_QUERY_LATCH => {
                let vk = wparam as i32;
                // SAFETY: Polling `GetAsyncKeyState` twice to test one-shot latch consumption.
                let first = unsafe { GetAsyncKeyState(vk) } as u16;
                let second = unsafe { GetAsyncKeyState(vk) } as u16;
                emit_line(&format!(
                    "RESP LATCH vk={vk} first=0x{first:04X} second=0x{second:04X}"
                ));
                0
            }
            WM_CMD_CLIP_CURSOR => {
                let rc = RECT {
                    left: REQ_CLIP_L.load(Ordering::Acquire),
                    top: REQ_CLIP_T.load(Ordering::Acquire),
                    right: REQ_CLIP_R.load(Ordering::Acquire),
                    bottom: REQ_CLIP_B.load(Ordering::Acquire),
                };
                let mut out_rc = RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                // SAFETY: Calling `ClipCursor`/`GetClipCursor` (intercepted by injected DLL).
                unsafe {
                    ClipCursor(&rc);
                    GetClipCursor(&mut out_rc);
                }
                emit_line(&format!(
                    "RESP CLIP rect={},{},{},{}",
                    out_rc.left, out_rc.top, out_rc.right, out_rc.bottom
                ));
                0
            }
            WM_CMD_DRAIN_RAWBUF => {
                let mut needed: UINT = 0;
                // SAFETY: Standard Win32 `GetRawInputBuffer` size query.
                let _ = unsafe {
                    GetRawInputBuffer(null_mut(), &mut needed, size_of::<RAWINPUTHEADER>() as UINT)
                };
                let mut buf = vec![0u8; (needed as usize).max(size_of::<RAWINPUT>() * 8)];
                let mut buf_sz = buf.len() as UINT;
                // SAFETY: Valid heap buffer passed to `GetRawInputBuffer`.
                let count = unsafe {
                    GetRawInputBuffer(
                        buf.as_mut_ptr() as *mut c_void,
                        &mut buf_sz,
                        size_of::<RAWINPUTHEADER>() as UINT,
                    )
                };
                let mut deltas = Vec::new();
                if count != u32::MAX {
                    let align = size_of::<usize>();
                    let mut off = 0usize;
                    for _ in 0..count {
                        if off + size_of::<RAWINPUTHEADER>() > buf.len() {
                            break;
                        }
                        // SAFETY: Reading aligned `RAWINPUT` entry written by `GetRawInputBuffer`.
                        let pkt = unsafe {
                            core::ptr::read_unaligned(buf.as_ptr().add(off) as *const RAWINPUT)
                        };
                        if pkt.header.dw_type == RIM_TYPEMOUSE {
                            // SAFETY: `dw_type == RIM_TYPEMOUSE` selects `mouse` union variant.
                            let (dx, dy) =
                                unsafe { (pkt.data.mouse.l_last_x, pkt.data.mouse.l_last_y) };
                            deltas.push(format!("{dx},{dy}"));
                        }
                        let step = ((pkt.header.dw_size as usize) + (align - 1)) & !(align - 1);
                        if step == 0 {
                            break;
                        }
                        off += step;
                    }
                }
                let mut cur = POINT { x: 0, y: 0 };
                // SAFETY: Valid stack `POINT`.
                unsafe { GetCursorPos(&mut cur) };
                emit_line(&format!(
                    "RESP RAWBUF count={count} deltas={} cur={},{}",
                    deltas.join(";"),
                    cur.x,
                    cur.y
                ));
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
                    emit_line(&format!("RESP XINPUT_STATE user={user} rc=999999"));
                    return 0;
                }
                // SAFETY: Resolving standard XInput exports from a loaded XInput DLL handle.
                let p_get = unsafe { GetProcAddress(hmod, c"XInputGetState".as_ptr().cast()) };
                // SAFETY: Resolving standard XInput exports from a loaded XInput DLL handle.
                let p_cap =
                    unsafe { GetProcAddress(hmod, c"XInputGetCapabilities".as_ptr().cast()) };
                if p_get.is_null() || p_cap.is_null() {
                    emit_line(&format!("RESP XINPUT_STATE user={user} rc=999998"));
                    return 0;
                }
                // SAFETY: Function pointer matches `XInputGetState` ABI.
                let f_get: FnXInputGetState = unsafe { core::mem::transmute(p_get) };
                // SAFETY: Function pointer matches `XInputGetCapabilities` ABI.
                let f_cap: FnXInputGetCapabilities = unsafe { core::mem::transmute(p_cap) };
                let mut st = XINPUT_STATE::default();
                let mut cap = XINPUT_CAPABILITIES::default();
                // SAFETY: Valid stack structs passed to XInput functions.
                let rc = unsafe { f_get(user, &mut st) };
                // SAFETY: Valid stack structs passed to XInput functions.
                let cap_rc = unsafe { f_cap(user, 1, &mut cap) };
                emit_line(&format!(
                    "RESP XINPUT_STATE user={user} rc={rc} pkt={} btns=0x{:04X} lt={} rt={} lx={} ly={} rx={} ry={} cap_rc={cap_rc} cap_type={} cap_sub={}",
                    st.dw_packet_number,
                    st.gamepad.w_buttons,
                    st.gamepad.b_left_trigger,
                    st.gamepad.b_right_trigger,
                    st.gamepad.s_thumb_lx,
                    st.gamepad.s_thumb_ly,
                    st.gamepad.s_thumb_rx,
                    st.gamepad.s_thumb_ry,
                    cap.typ,
                    cap.sub_type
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
                // SAFETY: Valid stack vibration struct passed to `XInputSetState`.
                let rc = unsafe { f_set(user, &mut vib) };
                emit_line(&format!("RESP XINPUT_VIB user={user} rc={rc}"));
                0
            }
            WM_CMD_LOAD_DINPUT => {
                let wide: Vec<u16> = "dinput8.dll\0".encode_utf16().collect();
                // SAFETY: Loading standard Windows `dinput8.dll`.
                let hmod = unsafe { LoadLibraryW(wide.as_ptr()) };
                emit_line(&format!("RESP DINPUT_LOAD ok={}", i32::from(hmod != 0)));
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
                // SAFETY: Slot 3 = CreateDevice on `IDirectInput8W`.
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

                // SAFETY: Slot 13 = SetCooperativeLevel, slot 7 = Acquire.
                let f_scl: FnSetCoop = unsafe { core::mem::transmute(vtbl_fn(kb, 13)) };
                // SAFETY: Slot 7 = Acquire.
                let f_acq: FnAcquire = unsafe { core::mem::transmute(vtbl_fn(kb, 7)) };
                // SAFETY: Calling COM methods on keyboard/mouse devices.
                let hr_scl_kb = unsafe { f_scl(kb, hwnd, DISCL_FOREGROUND | DISCL_EXCLUSIVE) };
                // SAFETY: Calling COM methods.
                let hr_acq_kb = unsafe { f_acq(kb) };
                // SAFETY: Calling COM methods.
                let hr_scl_ms = unsafe { f_scl(ms, hwnd, DISCL_FOREGROUND | DISCL_EXCLUSIVE) };
                // SAFETY: Calling COM methods.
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
                // SAFETY: Valid COM calls.
                let hr_p = unsafe { f_poll(kb) };
                // SAFETY: Valid 256-byte buffer.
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
                let b1 = i32::from((ms_st.rgb_buttons[1] & 0x80) != 0);
                emit_line(&format!(
                    "RESP DINPUT_STATE ok=1 hr_p={hr_p} hr_k={hr_k} hr_m={hr_m} w={w_down} rshift={rshift_down} lshift={lshift_down} lx={} ly={} lz={} b0={b0} b1={b1}",
                    ms_st.l_x, ms_st.l_y, ms_st.l_z
                ));
                0
            }
            WM_CMD_QUERY_DINPUT_DATA => {
                let kb = DI_KB.load(Ordering::Acquire);
                let ms = DI_MOUSE.load(Ordering::Acquire);
                if kb.is_null() || ms.is_null() {
                    emit_line("RESP DINPUT_DATA ok=0");
                    return 0;
                }
                // SAFETY: Slot 10 = GetDeviceData.
                let f_gdd: FnGetDeviceData = unsafe { core::mem::transmute(vtbl_fn(kb, 10)) };
                let mut kb_evts = [DIDEVICEOBJECTDATA::default(); 16];
                let mut kb_cnt = kb_evts.len() as DWORD;
                let mut ms_evts = [DIDEVICEOBJECTDATA::default(); 16];
                let mut ms_cnt = ms_evts.len() as DWORD;
                // SAFETY: Valid arrays and count pointers.
                let hr_k = unsafe {
                    f_gdd(
                        kb,
                        size_of::<DIDEVICEOBJECTDATA>() as DWORD,
                        kb_evts.as_mut_ptr() as *mut c_void,
                        &mut kb_cnt,
                        0,
                    )
                };
                // SAFETY: Valid arrays and count pointers.
                let hr_m = unsafe {
                    f_gdd(
                        ms,
                        size_of::<DIDEVICEOBJECTDATA>() as DWORD,
                        ms_evts.as_mut_ptr() as *mut c_void,
                        &mut ms_cnt,
                        0,
                    )
                };
                let kb_str: Vec<String> = kb_evts[..kb_cnt as usize]
                    .iter()
                    .map(|e| format!("0x{:02X}:0x{:02X}", e.dw_ofs, e.dw_data))
                    .collect();
                let ms_str: Vec<String> = ms_evts[..ms_cnt as usize]
                    .iter()
                    .map(|e| format!("{}:{}", e.dw_ofs, e.dw_data as i32))
                    .collect();
                emit_line(&format!(
                    "RESP DINPUT_DATA ok=1 hr_k={hr_k} hr_m={hr_m} kb={} ms={}",
                    kb_str.join(","),
                    ms_str.join(",")
                ));
                0
            }
            WM_CLOSE | WM_DESTROY => {
                // SAFETY: Exiting message loop.
                unsafe { PostQuitMessage(0) };
                0
            }
            // SAFETY: Default window procedure.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    pub fn run_hidden_window_loop() {
        let parent_class: Vec<u16> = "VirtInputHiddenTestWnd\0".encode_utf16().collect();
        let secondary_class: Vec<u16> = "VirtInputHiddenTestWndB\0".encode_utf16().collect();
        let child_class: Vec<u16> = "VirtInputHiddenChildCtrl\0".encode_utf16().collect();
        let title: Vec<u16> = "VirtInputHiddenTarget\0".encode_utf16().collect();
        let title_b: Vec<u16> = "VirtInputHiddenTargetB\0".encode_utf16().collect();
        let child_title: Vec<u16> = "ChildCtrl\0".encode_utf16().collect();
        // SAFETY: Querying current module instance handle.
        let h_inst = unsafe { GetModuleHandleW(null()) };

        let wc_parent = WNDCLASSW {
            style: CS_DBLCLKS,
            lpfn_wnd_proc: parent_wndproc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: h_inst,
            h_icon: 0,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: parent_class.as_ptr(),
        };
        let wc_secondary = WNDCLASSW {
            style: CS_DBLCLKS,
            lpfn_wnd_proc: secondary_wndproc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: h_inst,
            h_icon: 0,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: secondary_class.as_ptr(),
        };
        let wc_child = WNDCLASSW {
            style: CS_DBLCLKS,
            lpfn_wnd_proc: child_ctrl_wndproc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: h_inst,
            h_icon: 0,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: child_class.as_ptr(),
        };
        // SAFETY: Registering local window classes.
        unsafe {
            RegisterClassW(&wc_parent);
            RegisterClassW(&wc_secondary);
            RegisterClassW(&wc_child);
        }

        // Create strictly invisible off-screen popup window (no WS_VISIBLE, never ShowWindow!).
        // SAFETY: Standard `CreateWindowExW` call with valid NUL-terminated class/title strings.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                parent_class.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                WINDOW_ORIGIN_X,
                WINDOW_ORIGIN_Y,
                640,
                480,
                0,
                0,
                h_inst,
                null_mut(),
            )
        };
        assert_ne!(hwnd, 0, "failed to create hidden Win32 target window");
        TARGET_HWND.store(hwnd, Ordering::Release);

        // Second distinct top-level hidden popup window for multi-HWND `retarget_hwnd` testing.
        // SAFETY: Standard `CreateWindowExW` call with valid NUL-terminated class/title strings.
        let hwnd_b = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                secondary_class.as_ptr(),
                title_b.as_ptr(),
                WS_POPUP,
                WINDOW_ORIGIN_X + 700,
                WINDOW_ORIGIN_Y,
                640,
                480,
                0,
                0,
                h_inst,
                null_mut(),
            )
        };
        assert_ne!(hwnd_b, 0, "failed to create second hidden Win32 window");

        // Child control positioned at parent client (400, 260, 200x120), also strictly hidden.
        // SAFETY: Creating child window owned by `hwnd`.
        let child_hwnd = unsafe {
            CreateWindowExW(
                0,
                child_class.as_ptr(),
                child_title.as_ptr(),
                WS_CHILD,
                400,
                260,
                200,
                120,
                hwnd,
                0,
                h_inst,
                null_mut(),
            )
        };
        assert_ne!(child_hwnd, 0, "failed to create hidden child control");
        CHILD_CTRL_HWND.store(child_hwnd, Ordering::Release);

        // Stdin command reader + EOF exit + 20s hard watchdog so child can never linger.
        std::thread::spawn(move || {
            let reader = BufReader::new(std::io::stdin());
            for line in reader.lines().map_while(Result::ok) {
                let h = TARGET_HWND.load(Ordering::Acquire);
                if h == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed == "QUERY_VIS" {
                    // SAFETY: Posting custom query message to our own UI window.
                    unsafe { PostMessageW(h, WM_CMD_QUERY_VIS, 0, 0) };
                } else if let Some(rest) = trimmed.strip_prefix("QUERY_LATCH ") {
                    if let Ok(vk) = rest.trim().parse::<usize>() {
                        // SAFETY: Posting custom query message to our own UI window.
                        unsafe { PostMessageW(h, WM_CMD_QUERY_LATCH, vk, 0) };
                    }
                } else if let Some(rest) = trimmed.strip_prefix("CLIP ") {
                    let nums: Vec<i32> = rest
                        .split_whitespace()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    if nums.len() == 4 {
                        REQ_CLIP_L.store(nums[0], Ordering::Release);
                        REQ_CLIP_T.store(nums[1], Ordering::Release);
                        REQ_CLIP_R.store(nums[2], Ordering::Release);
                        REQ_CLIP_B.store(nums[3], Ordering::Release);
                        // SAFETY: Posting custom clip command to our own UI window.
                        unsafe { PostMessageW(h, WM_CMD_CLIP_CURSOR, 0, 0) };
                    }
                } else if trimmed == "DRAIN_RAWBUF" {
                    // SAFETY: Posting custom drain command to our own UI window.
                    unsafe { PostMessageW(h, WM_CMD_DRAIN_RAWBUF, 0, 0) };
                } else if trimmed == "LOAD_XINPUT" {
                    // SAFETY: Posting XInput load command to our own UI window.
                    unsafe { PostMessageW(h, WM_CMD_LOAD_XINPUT, 0, 0) };
                } else if let Some(rest) = trimmed.strip_prefix("QUERY_XINPUT ") {
                    if let Ok(user) = rest.trim().parse::<usize>() {
                        // SAFETY: Posting XInput query command to our own UI window.
                        unsafe { PostMessageW(h, WM_CMD_QUERY_XINPUT, user, 0) };
                    }
                } else if let Some(rest) = trimmed.strip_prefix("SET_XINPUT_VIB ") {
                    let nums: Vec<usize> = rest
                        .split_whitespace()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    if nums.len() == 3 {
                        let packed = (nums[1] & 0xFFFF) | ((nums[2] & 0xFFFF) << 16);
                        // SAFETY: Posting XInput vibration command to our own UI window.
                        unsafe { PostMessageW(h, WM_CMD_SET_XINPUT_VIB, nums[0], packed as isize) };
                    }
                } else if trimmed == "LOAD_DINPUT" {
                    // SAFETY: Posting DirectInput load command to our own UI window.
                    unsafe { PostMessageW(h, WM_CMD_LOAD_DINPUT, 0, 0) };
                } else if trimmed == "INIT_DINPUT" {
                    // SAFETY: Posting DirectInput init command to our own UI window.
                    unsafe { PostMessageW(h, WM_CMD_INIT_DINPUT, 0, 0) };
                } else if trimmed == "QUERY_DINPUT" {
                    // SAFETY: Posting DirectInput query command to our own UI window.
                    unsafe { PostMessageW(h, WM_CMD_QUERY_DINPUT, 0, 0) };
                } else if trimmed == "QUERY_DINPUT_DATA" {
                    // SAFETY: Posting DirectInput buffered data query to our own UI window.
                    unsafe { PostMessageW(h, WM_CMD_QUERY_DINPUT_DATA, 0, 0) };
                } else if trimmed == "QUIT" {
                    break;
                }
            }
            let h = TARGET_HWND.load(Ordering::Acquire);
            if h != 0 {
                // SAFETY: Posting close/quit to our own window handle.
                unsafe {
                    PostMessageW(h, WM_CLOSE, 0, 0);
                    PostMessageW(h, WM_QUIT, 0, 0);
                }
            }
        });
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(20));
            std::process::exit(0);
        });

        // SAFETY: `GetCurrentProcessId` is always safe.
        let pid = unsafe { GetCurrentProcessId() };
        emit_line(&format!(
            "READY pid={pid} hwnd={hwnd} hwnd_b={hwnd_b} child={child_hwnd}"
        ));

        // SAFETY: Standard Win32 message loop.
        let mut msg: MSG = unsafe { zeroed() };
        while unsafe { GetMessageW(&mut msg, 0, 0, 0) } > 0 {
            // SAFETY: Standard Win32 message dispatch.
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

/// Self-re-exec test target entrypoint. Runs only when `VIRT_INPUT_HIDDEN_TARGET_CHILD=1`.
#[test]
fn hidden_child_target_process() {
    if std::env::var(CHILD_ENV_KEY).as_deref() == Ok("1") {
        hidden_child::run_hidden_window_loop();
    }
}

// =============================================================================
// Parent Test Harness Helpers
// =============================================================================

struct HiddenTargetProcess {
    child: Child,
    pid: u32,
    hwnd: isize,
    hwnd_b: isize,
    lines_rx: mpsc::Receiver<String>,
    observed: Vec<String>,
}

impl HiddenTargetProcess {
    fn spawn() -> Self {
        let exe = std::env::current_exe().expect("current test exe");
        let mut child = Command::new(exe)
            .args(["--exact", "hidden_child_target_process", "--nocapture"])
            .env(CHILD_ENV_KEY, "1")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hidden target child");

        let stdout = child.stdout.take().expect("child stdout");
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut pid = 0u32;
        let mut hwnd = 0isize;
        let mut hwnd_b = 0isize;
        while Instant::now() < deadline {
            if let Ok(line) = rx.recv_timeout(Duration::from_millis(50))
                && let Some(rest) = line.strip_prefix("READY ")
            {
                for tok in rest.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("pid=") {
                        pid = v.parse().expect("parse pid");
                    } else if let Some(v) = tok.strip_prefix("hwnd=") {
                        hwnd = v.parse().expect("parse hwnd");
                    } else if let Some(v) = tok.strip_prefix("hwnd_b=") {
                        hwnd_b = v.parse().expect("parse hwnd_b");
                    }
                }
                break;
            }
        }
        assert!(
            pid != 0 && hwnd != 0 && hwnd_b != 0 && hwnd_b != hwnd,
            "hidden target failed to report READY with two distinct HWNDs"
        );

        Self {
            child,
            pid,
            hwnd,
            hwnd_b,
            lines_rx: rx,
            observed: Vec::new(),
        }
    }

    fn send_cmd(&mut self, cmd: &str) {
        if let Some(stdin) = self.child.stdin.as_mut() {
            writeln!(stdin, "{cmd}").expect("write child cmd");
            stdin.flush().expect("flush child cmd");
        }
    }

    fn wait_for_event<F>(&mut self, timeout: Duration, predicate: F) -> Option<String>
    where
        F: Fn(&str) -> bool,
    {
        if let Some(found) = self.observed.iter().find(|l| predicate(l)) {
            return Some(found.clone());
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match self
                .lines_rx
                .recv_timeout(rem.min(Duration::from_millis(50)))
            {
                Ok(line) => {
                    let matched = predicate(&line);
                    self.observed.push(line.clone());
                    if matched {
                        return Some(line);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        None
    }

    fn wait_for_count<F>(&mut self, expected: usize, timeout: Duration, predicate: F) -> Vec<String>
    where
        F: Fn(&str) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            self.drain_observed();
            let hits: Vec<String> = self
                .observed
                .iter()
                .filter(|l| predicate(l))
                .cloned()
                .collect();
            if hits.len() >= expected || Instant::now() >= deadline {
                return hits;
            }
            if let Ok(line) = self.lines_rx.recv_timeout(Duration::from_millis(40)) {
                self.observed.push(line);
            }
        }
    }

    fn drain_observed(&mut self) {
        while let Ok(line) = self.lines_rx.try_recv() {
            self.observed.push(line);
        }
    }

    fn clear_observed(&mut self) {
        self.drain_observed();
        self.observed.clear();
    }

    fn shutdown_and_verify_exited(mut self) {
        drop(self.child.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait().expect("wait killed child");
    }
}

impl Drop for HiddenTargetProcess {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn find_matching_profile_hook_dll() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        for dir in exe.ancestors().skip(1).take(6) {
            let dll = dir.join(DEFAULT_HOOK_DLL_NAME);
            if dll.is_file() {
                return dll;
            }
        }
    }
    virt_input_host::resolve_dll_path(None).expect(
        "virt_input_hook.dll must be built (run `cargo build --release -p virt-input-hook` or `cargo test --workspace`)",
    )
}

fn make_test_attach_config(target: &HiddenTargetProcess, coord_space: CoordSpace) -> AttachConfig {
    let mut cfg = AttachConfig::new(target.pid, target.hwnd);
    cfg.dll_path = Some(find_matching_profile_hook_dll());
    cfg.guard_policy = AntiCheatPolicy::TargetOnly;
    cfg.timing = TimingProfile::DesktopUi;
    cfg.coord_space = coord_space;
    cfg
}

fn parse_char_units(lines: &[String], prefix: &str) -> String {
    let units: Vec<u16> = lines
        .iter()
        .filter_map(|l| l.strip_prefix(prefix))
        .filter_map(|hex| u16::from_str_radix(hex.trim(), 16).ok())
        .collect();
    String::from_utf16(&units).expect("valid UTF-16 sequence")
}

// =============================================================================
// Phase 1 Real-Process Integration Tests
// =============================================================================

#[test]
fn real_process_attach_input_detach_and_same_pid_reattach_succeeds() {
    let mut target = HiddenTargetProcess::spawn();

    let sess1 = VirtInputSession::attach(make_test_attach_config(&target, CoordSpace::Client))
        .expect("generation 1 attach must succeed");
    let st1 = sess1.status();
    assert!(
        st1.attached && st1.active,
        "session 1 must be active: {st1:?}"
    );
    assert_eq!(st1.host_generation, 1);
    assert_eq!(st1.dll_generation, 1);
    assert!(st1.wndproc_subclassed);
    assert_eq!(st1.dll_arch_bits, 64);

    sess1
        .send_mouse_click(120, 85, MouseButton::Left)
        .expect("gen 1 click");
    sess1.send_key(0x41, true).expect("gen 1 key A down");
    sess1.send_key(0x41, false).expect("gen 1 key A up");

    let down1 = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.contains("EVT LBUTTONDOWN cx=120 cy=85 fg=1") && l.contains("lbtn=1")
        })
        .unwrap_or_else(|| panic!("missing gen 1 LBUTTONDOWN; observed={:?}", target.observed));
    assert!(down1.contains("fg=1"));
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT KEYDOWN vk=65") && l.contains("fg=1 async=1")
            })
            .is_some(),
        "missing gen 1 KEYDOWN A; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| l.contains("EVT RAWINPUT"))
            .is_some(),
        "missing gen 1 synthetic WM_INPUT/GetRawInputData; observed={:?}",
        target.observed
    );

    sess1.detach();
    std::thread::sleep(Duration::from_millis(60));
    target.clear_observed();

    let sess2 = VirtInputSession::attach(make_test_attach_config(&target, CoordSpace::Client))
        .expect("generation 2 same-PID re-attach must succeed");
    let st2 = sess2.status();
    assert!(
        st2.attached && st2.active,
        "session 2 must be active: {st2:?}"
    );
    assert_eq!(st2.host_generation, 2);
    assert_eq!(st2.dll_generation, 2);
    assert!(st2.wndproc_subclassed);

    sess2
        .send_mouse_click(310, 210, MouseButton::Left)
        .expect("gen 2 click");
    sess2.send_key(0x5A, true).expect("gen 2 key Z down");
    sess2.send_key(0x5A, false).expect("gen 2 key Z up");

    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT LBUTTONDOWN cx=310 cy=210 fg=1") && l.contains("lbtn=1")
            })
            .is_some(),
        "missing gen 2 LBUTTONDOWN; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT KEYDOWN vk=90") && l.contains("fg=1 async=1")
            })
            .is_some(),
        "missing gen 2 KEYDOWN Z; observed={:?}",
        target.observed
    );

    sess2.detach();
    target.shutdown_and_verify_exited();
}

#[test]
fn real_process_duplicate_attach_detach_now_and_retarget_hwnd() {
    let mut target = HiddenTargetProcess::spawn();
    let cfg = make_test_attach_config(&target, CoordSpace::Client);

    let sess1 = Arc::new(VirtInputSession::attach(cfg.clone()).expect("attach gen 1"));
    let sess1_clone = Arc::clone(&sess1);

    // 1. Duplicate attach on the same PID (both exact and case-variant prefix) must be rejected.
    let dup_exact = VirtInputSession::attach(cfg.clone());
    assert!(
        matches!(dup_exact, Err(VirtInputError::ShmCreationFailed(_))),
        "duplicate attach must fail with ShmCreationFailed"
    );
    let mut cfg_lower = cfg.clone();
    cfg_lower.ipc_prefix = cfg_lower.ipc_prefix.to_ascii_lowercase();
    let dup_case = VirtInputSession::attach(cfg_lower);
    assert!(
        matches!(dup_case, Err(VirtInputError::ShmCreationFailed(_))),
        "case-variant duplicate attach must fail with ShmCreationFailed"
    );

    // 2. Invalid retargets must fail without mutating `hwnd()`.
    assert_eq!(
        sess1.retarget_hwnd(0),
        Err(VirtInputError::InvalidTarget {
            pid: target.pid,
            hwnd: 0,
        })
    );
    assert_eq!(sess1.hwnd(), target.hwnd);
    assert_eq!(
        sess1.retarget_hwnd(0x1234),
        Err(VirtInputError::InvalidTarget {
            pid: target.pid,
            hwnd: 0x1234,
        })
    );
    assert_eq!(sess1.hwnd(), target.hwnd);

    // Distinct two-HWND retargeting: send events to `hwnd_a` (including a 0ms-sleep `EVT_CHAR`
    // immediately before `retarget_hwnd(hwnd_b)` to verify FIFO ring ordering), switch to `hwnd_b`,
    // send distinct events to `hwnd_b`, and assert strict per-window delivery with zero leakage.
    assert_ne!(target.hwnd_b, 0);
    assert_ne!(target.hwnd_b, target.hwnd);
    target.clear_observed();

    // Also verify `send_mouse_click_with_modifiers` counts happy-path modifier `EVT_KEY_UP` in
    // `events_sent` (1 mod down + move + down + up + 1 mod up = 5 events).
    let sent_before_click = sess1.events_sent();
    sess1
        .send_mouse_click_with_modifiers(111, 77, MouseButton::Left, &[0x11])
        .expect("hwnd_a click with modifier");
    assert_eq!(
        sess1.events_sent(),
        sent_before_click + 5,
        "send_mouse_click_with_modifiers must count happy-path modifier EVT_KEY_UP"
    );
    sess1
        .send_text_unicode("A")
        .expect("hwnd_a pre-retarget char A");
    sess1
        .retarget_hwnd(target.hwnd_b)
        .expect("retarget to distinct same-PID hwnd_b must succeed");
    assert_eq!(sess1.hwnd(), target.hwnd_b);
    assert!(sess1.is_active_for(target.hwnd_b));
    assert!(!sess1.is_active_for(target.hwnd));

    sess1
        .send_text_unicode("B")
        .expect("hwnd_b post-retarget char B");
    sess1
        .send_mouse_click(222, 133, MouseButton::Left)
        .expect("hwnd_b click");
    assert!(
        sess1.wait_ring_drained(Duration::from_secs(2)),
        "ring must drain cleanly across two-HWND retarget"
    );
    assert_eq!(
        sess1.status().hwnd,
        Some(target.hwnd_b),
        "DLL shm.target_hwnd must reflect hwnd_b after EVT_RETARGET_HWND drains"
    );

    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT LBUTTONDOWN cx=111 cy=77 fg=1") && l.contains("lbtn=1")
            })
            .is_some(),
        "hwnd_a missed its pre-retarget click; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| l == "EVT KEYUP vk=17")
            .is_some(),
        "hwnd_a missed modifier KEYUP; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| l == "EVT CHAR unit=0x0041")
            .is_some(),
        "hwnd_a missed pre-retarget char A; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| l
                == "EVT WND_B CHAR unit=0x0042")
            .is_some(),
        "hwnd_b missed post-retarget char B; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l == "EVT WND_B LBUTTONDOWN cx=222 cy=133 fg=1 lbtn=1"
            })
            .is_some(),
        "hwnd_b missed post-retarget click; observed={:?}",
        target.observed
    );
    target.drain_observed();
    assert!(
        !target
            .observed
            .iter()
            .any(|l| l == "EVT CHAR unit=0x0042" || l.contains("EVT LBUTTONDOWN cx=222 cy=133")),
        "hwnd_b events leaked to hwnd_a: {:?}",
        target.observed
    );
    assert!(
        !target.observed.iter().any(|l| {
            l == "EVT WND_B CHAR unit=0x0041" || l.contains("EVT WND_B LBUTTONDOWN cx=111 cy=77")
        }),
        "hwnd_a pre-retarget events leaked to hwnd_b: {:?}",
        target.observed
    );

    // Round-trip retarget back to `hwnd_a` and verify delivery returns strictly to `hwnd_a`.
    target.clear_observed();
    sess1
        .retarget_hwnd(target.hwnd)
        .expect("round-trip retarget back to hwnd_a must succeed");
    assert_eq!(sess1.hwnd(), target.hwnd);
    sess1
        .send_text_unicode("C")
        .expect("hwnd_a post-return char C");
    assert!(sess1.wait_ring_drained(Duration::from_secs(2)));
    assert_eq!(sess1.status().hwnd, Some(target.hwnd));
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| l == "EVT CHAR unit=0x0043")
            .is_some(),
        "hwnd_a missed char C after round-trip retarget; observed={:?}",
        target.observed
    );
    target.drain_observed();
    assert!(
        !target
            .observed
            .iter()
            .any(|l| l == "EVT WND_B CHAR unit=0x0043"),
        "hwnd_a char C leaked to hwnd_b: {:?}",
        target.observed
    );

    // Deactivated retarget must fail with `Inactive` without mutating state.
    sess1.deactivate();
    assert_eq!(
        sess1.retarget_hwnd(target.hwnd),
        Err(VirtInputError::Inactive)
    );
    assert_eq!(sess1.hwnd(), target.hwnd);

    // 3. `detach_now()` through `Arc` immediately frees the active-PID slot even while a clone
    //    remains alive, enabling immediate gen-2 re-attach.
    sess1.detach_now().expect("first detach_now must succeed");
    assert_eq!(sess1.detach_now(), Err(VirtInputError::AlreadyDetached));
    assert!(!sess1.status().attached);
    assert!(!sess1.status().active);

    target.clear_observed();
    let sess2 = VirtInputSession::attach(cfg).expect("re-attach after detach_now must succeed");
    assert_eq!(sess2.status().host_generation, 2);
    sess2
        .send_mouse_click(140, 95, MouseButton::Left)
        .expect("gen 2 click");
    assert!(
        sess2.wait_ring_drained(Duration::from_secs(2)),
        "wait_ring_drained must succeed on gen 2 click"
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT LBUTTONDOWN cx=140 cy=95")
            })
            .is_some(),
        "gen 2 click missing after detach_now re-attach; observed={:?}",
        target.observed
    );

    sess2.detach();
    drop(sess1_clone);
    drop(sess1);
    target.shutdown_and_verify_exited();
}

#[test]
fn real_process_simultaneous_multi_session_isolation() {
    let mut target_a = HiddenTargetProcess::spawn();
    let mut target_b = HiddenTargetProcess::spawn();
    assert_ne!(target_a.pid, target_b.pid);

    let sess_a = VirtInputSession::attach(make_test_attach_config(&target_a, CoordSpace::Client))
        .expect("attach session A");
    let sess_b = VirtInputSession::attach(make_test_attach_config(&target_b, CoordSpace::Client))
        .expect("attach session B");

    assert!(sess_a.is_active_for(target_a.hwnd));
    assert!(sess_b.is_active_for(target_b.hwnd));

    sess_a
        .send_mouse_click(90, 70, MouseButton::Left)
        .expect("A click");
    sess_b
        .send_mouse_click(250, 190, MouseButton::Left)
        .expect("B click");
    sess_a.send_key(0x41, true).expect("A key down");
    sess_a.send_key(0x41, false).expect("A key up");
    sess_b.send_key(0x42, true).expect("B key down");
    sess_b.send_key(0x42, false).expect("B key up");

    assert!(
        target_a
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT LBUTTONDOWN cx=90 cy=70 fg=1")
            })
            .is_some(),
        "target A missed its click; observed={:?}",
        target_a.observed
    );
    assert!(
        target_a
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT KEYDOWN vk=65") && l.contains("fg=1 async=1")
            })
            .is_some(),
        "target A missed key A; observed={:?}",
        target_a.observed
    );

    assert!(
        target_b
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT LBUTTONDOWN cx=250 cy=190 fg=1")
            })
            .is_some(),
        "target B missed its click; observed={:?}",
        target_b.observed
    );
    assert!(
        target_b
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT KEYDOWN vk=66") && l.contains("fg=1 async=1")
            })
            .is_some(),
        "target B missed key B; observed={:?}",
        target_b.observed
    );

    target_a.drain_observed();
    target_b.drain_observed();
    assert!(
        !target_a
            .observed
            .iter()
            .any(|l| l.contains("vk=66") || l.contains("cx=250")),
        "target A unexpectedly received target B events: {:?}",
        target_a.observed
    );
    assert!(
        !target_b
            .observed
            .iter()
            .any(|l| l.contains("vk=65") || l.contains("cx=90")),
        "target B unexpectedly received target A events: {:?}",
        target_b.observed
    );

    sess_a.detach();
    sess_b.detach();
    target_a.shutdown_and_verify_exited();
    target_b.shutdown_and_verify_exited();
}

// =============================================================================
// Phase 2A Tier 1 + Tier 2A Real-Process Integration Tests
// =============================================================================

#[test]
fn real_process_tier1_unicode_hwheel_xbutton_dblclk_msgpos_latch_visibility_and_child_routing() {
    let mut target = HiddenTargetProcess::spawn();
    let mut cfg = make_test_attach_config(&target, CoordSpace::Client);
    cfg.spoof_window_visibility = true;
    cfg.route_child_windows = true;

    let sess = VirtInputSession::attach(cfg).expect("attach Tier 1 session");

    // 1. IsWindowVisible / IsIconic spoofing on a strictly hidden window
    target.send_cmd("QUERY_VIS");
    let vis_resp = target
        .wait_for_event(Duration::from_secs(3), |l| l.starts_with("RESP VIS "))
        .unwrap_or_else(|| panic!("missing RESP VIS; observed={:?}", target.observed));
    assert_eq!(vis_resp, "RESP VIS visible=1 iconic=0");

    // 2. Unicode Japanese + surrogate-pair emoji via WM_CHAR
    let sample_text = "あいう😀テスト";
    sess.send_text_unicode(sample_text)
        .expect("send unicode text");
    let char_lines = target.wait_for_count(8, Duration::from_secs(3), |l| {
        l.starts_with("EVT CHAR unit=0x")
    });
    assert_eq!(
        parse_char_units(&char_lines, "EVT CHAR unit=0x"),
        sample_text,
        "UTF-16 WM_CHAR reconstruction mismatch: {char_lines:?}"
    );

    // 3. Horizontal wheel (WM_MOUSEHWHEEL)
    sess.send_hwheel(2).expect("send hwheel");
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| l == "EVT HWHEEL delta=240")
            .is_some(),
        "missing WM_MOUSEHWHEEL; observed={:?}",
        target.observed
    );

    // 4. XButton1 / XButton2 down+up (WM_XBUTTONDOWN / WM_XBUTTONUP)
    sess.send_mouse_click(130, 90, MouseButton::X1)
        .expect("X1 click");
    sess.send_mouse_click(135, 95, MouseButton::X2)
        .expect("X2 click");
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.starts_with("EVT XBUTTONDOWN btn=1") && l.contains("0x0020")
            })
            .is_some(),
        "missing X1 down; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| l == "EVT XBUTTONUP btn=1")
            .is_some(),
        "missing X1 up; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.starts_with("EVT XBUTTONDOWN btn=2") && l.contains("0x0040")
            })
            .is_some(),
        "missing X2 down; observed={:?}",
        target.observed
    );

    // 5. Double-click (WM_LBUTTONDBLCLK) + GetMessagePos returns virtual screen coords (not host mouse!)
    sess.send_mouse_double_click(150, 100, MouseButton::Left)
        .expect("double click");
    let expected_msgpos = format!("msgpos={},{}", WINDOW_ORIGIN_X + 150, WINDOW_ORIGIN_Y + 100);
    let dbl = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("EVT LBUTTONDBLCLK cx=150 cy=100")
        })
        .unwrap_or_else(|| panic!("missing WM_LBUTTONDBLCLK; observed={:?}", target.observed));
    assert!(
        dbl.contains(&expected_msgpos),
        "GetMessagePos must return virtual coords ({expected_msgpos}), got: {dbl}"
    );

    // 6. Right-side modifiers (VK_RSHIFT = 0x36, VK_RCONTROL = 0x1D + ext=1) & WM_SYSKEYDOWN
    sess.send_key(0xA1, true).expect("RShift down");
    sess.send_key(0xA1, false).expect("RShift up");
    sess.send_key(0xA3, true).expect("RCtrl down");
    sess.send_key(0xA3, false).expect("RCtrl up");
    sess.send_sys_key(0x70, true).expect("SysKey F1 down");
    sess.send_sys_key(0x70, false).expect("SysKey F1 up");
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT KEYDOWN vk=16 scan=0x36 ext=0")
            })
            .is_some(),
        "missing RShift scan=0x36; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.contains("EVT KEYDOWN vk=17 scan=0x1D ext=1")
            })
            .is_some(),
        "missing RCtrl scan=0x1D ext=1; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.starts_with("EVT SYSKEYDOWN vk=112")
            })
            .is_some(),
        "missing WM_SYSKEYDOWN F1; observed={:?}",
        target.observed
    );

    // 7. GetAsyncKeyState latch bit: tap VK_F9 (0x78=120) -> 1st poll 0x0001, 2nd poll 0x0000
    //    (Using F9 without polling it in WM_KEYDOWN? Note WM_KEYDOWN calls GetAsyncKeyState once
    //    while down -> consumes latch while down -> let's test by checking F9 right after down+up:
    //    WM_KEYDOWN already consumed latch on down, so let's verify with VK_F10 or verify latch
    //    behavior cleanly by sending a key whose WM_KEYDOWN is not polled, OR checking via a second
    //    press: actually WM_KEYDOWN DOES call GetAsyncKeyState(vk) in parent_wndproc above!
    //    Instead, let's test child control click + text routing and test latch on a modifier alias
    //    VK_RSHIFT/VK_SHIFT or check right after sending.)
    //    Specifically: press VK_RCONTROL (0xA3) -> parent_wndproc receives WM_KEYDOWN(vk=17=VK_CONTROL)
    //    and polls GetAsyncKeyState(17), leaving VK_F9? No, even cleaner: press VK_LBUTTON? No,
    //    WM_KEYDOWN only polls `wparam` (VK_CONTROL=17); if we tap VK_F9 via `send_sys_key(0x78)`
    //    (`WM_SYSKEYDOWN` does NOT call `GetAsyncKeyState`), then `QUERY_LATCH 120` observes the
    //    exact unconsumed one-shot `0x0001` -> `0x0000` transition!
    sess.send_sys_key(0x78, true).expect("sys F9 down");
    sess.send_sys_key(0x78, false).expect("sys F9 up");
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l.starts_with("EVT SYSKEYDOWN vk=120")
            })
            .is_some(),
        "missing sys F9 down event"
    );
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| { l == "EVT SYSKEYUP vk=120" })
            .is_some(),
        "missing sys F9 up event"
    );
    target.send_cmd("QUERY_LATCH 120");
    let latch_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP LATCH vk=120 ")
        })
        .unwrap_or_else(|| panic!("missing RESP LATCH; observed={:?}", target.observed));
    assert_eq!(latch_resp, "RESP LATCH vk=120 first=0x0001 second=0x0000");

    // 8. Child control hit-test + click + Unicode text routing (child sits at parent (400,260,200x120))
    sess.send_mouse_click(450, 300, MouseButton::Left)
        .expect("click child control");
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l == "EVT CHILD_LBUTTONDOWN cx=50 cy=40 focus_eq=1"
            })
            .is_some(),
        "child control did not receive routed click; observed={:?}",
        target.observed
    );
    let child_text = "子窓OK";
    sess.send_text_unicode(child_text)
        .expect("send unicode to focused child control");
    let child_chars = target.wait_for_count(4, Duration::from_secs(3), |l| {
        l.starts_with("EVT CHILD_CHAR unit=0x")
    });
    assert_eq!(
        parse_char_units(&child_chars, "EVT CHILD_CHAR unit=0x"),
        child_text,
        "child control WM_CHAR mismatch: {child_chars:?}"
    );

    sess.detach();
    target.shutdown_and_verify_exited();
}

#[test]
fn real_process_tier2a_clip_cursor_retention_get_raw_input_buffer_and_clamping() {
    let mut target = HiddenTargetProcess::spawn();
    let cfg = make_test_attach_config(&target, CoordSpace::Screen);
    let sess = VirtInputSession::attach(cfg).expect("attach Tier 2A session");

    // 1. Target calls ClipCursor([-19950, -19950, -19750, -19750]) -> GetClipCursor must retain it!
    let clip_l = WINDOW_ORIGIN_X + 50;
    let clip_t = WINDOW_ORIGIN_Y + 50;
    let clip_r = WINDOW_ORIGIN_X + 250;
    let clip_b = WINDOW_ORIGIN_Y + 250;
    target.send_cmd(&format!("CLIP {clip_l} {clip_t} {clip_r} {clip_b}"));
    let clip_resp = target
        .wait_for_event(Duration::from_secs(3), |l| l.starts_with("RESP CLIP "))
        .unwrap_or_else(|| panic!("missing RESP CLIP; observed={:?}", target.observed));
    assert_eq!(
        clip_resp,
        format!("RESP CLIP rect={clip_l},{clip_t},{clip_r},{clip_b}")
    );

    // 2. Drain any initial raw buffer packets, then send 3 relative mouse deltas (including huge +500/-500)
    target.send_cmd("DRAIN_RAWBUF");
    let _ = target.wait_for_event(Duration::from_secs(3), |l| l.starts_with("RESP RAWBUF "));
    target.clear_observed();

    sess.send_mouse_relative(40, -15).expect("rel 1");
    sess.send_mouse_relative(500, -500).expect("rel 2");
    sess.send_mouse_relative(-20, 30).expect("rel 3");
    // Wait until DLL UI thread processed the 3 relative WM_INPUT events
    let _ = target.wait_for_count(3, Duration::from_secs(3), |l| l == "EVT RAWINPUT type=0");

    // 3. Query GetRawInputBuffer in target process: must return all 3 exact deltas AND clamped cursor!
    target.send_cmd("DRAIN_RAWBUF");
    let rawbuf_resp = target
        .wait_for_event(Duration::from_secs(3), |l| l.starts_with("RESP RAWBUF "))
        .unwrap_or_else(|| panic!("missing RESP RAWBUF; observed={:?}", target.observed));
    assert!(
        rawbuf_resp.contains("count=3 deltas=40,-15;500,-500;-20,30 "),
        "unexpected GetRawInputBuffer batch: {rawbuf_resp}"
    );
    // Verify GetCursorPos remained strictly clamped inside [clip_l..clip_r-1] x [clip_t..clip_b-1]
    let cur_part = rawbuf_resp
        .split("cur=")
        .nth(1)
        .expect("cur= token in RESP RAWBUF");
    let coords: Vec<i32> = cur_part
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    assert_eq!(coords.len(), 2, "invalid cur coords: {cur_part}");
    assert!(
        (clip_l..clip_r).contains(&coords[0]) && (clip_t..clip_b).contains(&coords[1]),
        "virtual cursor ({}, {}) escaped clip rect [{clip_l}..{clip_r}, {clip_t}..{clip_b}]",
        coords[0],
        coords[1]
    );

    sess.detach();
    target.shutdown_and_verify_exited();
}

// =============================================================================
// Phase 2B-1 Driverless Process-Isolated XInput Real-Process Integration Test
// =============================================================================

#[test]
fn real_process_tier2b_isolated_xinput_gamepad_and_lazy_load() {
    let mut target = HiddenTargetProcess::spawn();
    let sess = VirtInputSession::attach(make_test_attach_config(&target, CoordSpace::Client))
        .expect("attach XInput session");

    // 1. Dynamically load xinput1_4.dll AFTER attach to verify lazy module hook detection.
    target.send_cmd("LOAD_XINPUT");
    let load_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT_LOAD ")
        })
        .unwrap_or_else(|| panic!("missing RESP XINPUT_LOAD; observed={:?}", target.observed));
    assert_eq!(load_resp, "RESP XINPUT_LOAD ok=1");

    // Wait for worker loop lazy scan to install HOOK_MASK_XINPUT.
    let hook_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < hook_deadline {
        if (sess.status().hooks_installed_mask & HOOK_MASK_XINPUT) != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_ne!(
        sess.status().hooks_installed_mask & HOOK_MASK_XINPUT,
        0,
        "HOOK_MASK_XINPUT not set after post-attach LoadLibraryW(xinput): {:?}",
        sess.status()
    );

    // 2. Send virtual gamepad state for user 0 (auto-connects slot 0) and query inside target.
    let desired = GamepadState {
        buttons: GAMEPAD_BTN_A | GAMEPAD_BTN_START | GAMEPAD_BTN_DPAD_RIGHT,
        left_trigger: 180,
        right_trigger: 255,
        thumb_lx: -16_000,
        thumb_ly: 24_500,
        thumb_rx: 32_767,
        thumb_ry: -32_768,
    };
    sess.send_gamepad_state(0, desired)
        .expect("send gamepad state 0");

    target.clear_observed();
    target.send_cmd("QUERY_XINPUT 0");
    let st_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT_STATE user=0 ")
        })
        .unwrap_or_else(|| panic!("missing RESP XINPUT_STATE; observed={:?}", target.observed));
    let expected_btns = format!("btns=0x{:04X}", desired.buttons);
    assert!(
        st_resp.contains("rc=0 ")
            && st_resp.contains(&expected_btns)
            && st_resp.contains("lt=180 rt=255 lx=-16000 ly=24500 rx=32767 ry=-32768")
            && st_resp.contains("cap_rc=0 cap_type=1 cap_sub=1"),
        "unexpected XInput state/capabilities in target: {st_resp}"
    );

    // 3. Target calls XInputSetState(0, 12345, 54321) -> host reads exact vibration feedback.
    target.clear_observed();
    target.send_cmd("SET_XINPUT_VIB 0 12345 54321");
    let vib_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT_VIB user=0 ")
        })
        .unwrap_or_else(|| panic!("missing RESP XINPUT_VIB; observed={:?}", target.observed));
    assert_eq!(vib_resp, "RESP XINPUT_VIB user=0 rc=0");
    let vib = sess.gamepad_vibration(0).expect("read gamepad vibration");
    assert_eq!(vib.left_motor_speed, 12_345);
    assert_eq!(vib.right_motor_speed, 54_321);
    assert!(vib.seq >= 1);

    // 4. release_all() neutralizes gamepad inputs while preserving connection.
    sess.release_all().expect("release_all");
    target.clear_observed();
    target.send_cmd("QUERY_XINPUT 0");
    let neutral_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT_STATE user=0 ")
        })
        .unwrap_or_else(|| panic!("missing neutral RESP XINPUT_STATE"));
    assert!(
        neutral_resp.contains("rc=0 ")
            && neutral_resp.contains("btns=0x0000 lt=0 rt=0 lx=0 ly=0 rx=0 ry=0"),
        "release_all must reset virtual gamepad to neutral: {neutral_resp}"
    );

    // 5. Disconnect slot 0 -> passthrough to real XInput (never returns our synthetic buttons).
    sess.set_gamepad_connected(0, false)
        .expect("disconnect slot 0");
    sess.send_gamepad_state(0, desired)
        .expect("re-push then immediately disconnect");
    sess.set_gamepad_connected(0, false)
        .expect("disconnect slot 0 again");
    target.clear_observed();
    target.send_cmd("QUERY_XINPUT 0");
    let passthrough_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT_STATE user=0 ")
        })
        .unwrap_or_else(|| panic!("missing passthrough RESP XINPUT_STATE"));
    assert!(
        !passthrough_resp.contains("lx=-16000 ly=24500 rx=32767 ry=-32768"),
        "disconnected slot must pass through to real XInput, got: {passthrough_resp}"
    );

    // 6. Detach cleanly and verify passthrough remains intact.
    sess.detach();
    std::thread::sleep(Duration::from_millis(50));
    target.clear_observed();
    target.send_cmd("QUERY_XINPUT 0");
    let post_detach_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT_STATE user=0 ")
        })
        .unwrap_or_else(|| panic!("missing post-detach RESP XINPUT_STATE"));
    assert!(
        !post_detach_resp.contains("lx=-16000 ly=24500 rx=32767 ry=-32768"),
        "detached session must pass through to real XInput, got: {post_detach_resp}"
    );

    target.shutdown_and_verify_exited();
}

// =============================================================================
// Phase 2B-2 DirectInput (dinput8.dll) & 32-bit WoW64 Real-Process E2E Tests
// =============================================================================

#[test]
fn real_process_tier2b_directinput_keyboard_mouse_state_and_buffered_data() {
    let mut target = HiddenTargetProcess::spawn();
    let sess = VirtInputSession::attach(make_test_attach_config(&target, CoordSpace::Client))
        .expect("attach DirectInput session");

    // 1. Dynamically load dinput8.dll AFTER attach and wait for worker loop lazy scan to set HOOK_MASK_DINPUT.
    target.send_cmd("LOAD_DINPUT");
    let load_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP DINPUT_LOAD ")
        })
        .unwrap_or_else(|| panic!("missing RESP DINPUT_LOAD; observed={:?}", target.observed));
    assert_eq!(load_resp, "RESP DINPUT_LOAD ok=1");

    let hook_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < hook_deadline {
        if (sess.status().hooks_installed_mask & HOOK_MASK_DINPUT) != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_ne!(
        sess.status().hooks_installed_mask & HOOK_MASK_DINPUT,
        0,
        "HOOK_MASK_DINPUT not set after dinput8 load: {:?}",
        sess.status()
    );

    // 2. Create keyboard+mouse devices, set DISCL_FOREGROUND | DISCL_EXCLUSIVE, and Acquire()
    //    on our strictly hidden window -> hooks adjust cooperative level & succeed (hr=0)!
    target.send_cmd("INIT_DINPUT");
    let init_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP DINPUT_INIT ")
        })
        .unwrap_or_else(|| panic!("missing RESP DINPUT_INIT; observed={:?}", target.observed));
    assert!(
        init_resp.contains("ok=1")
            && init_resp.contains("acq_kb=0")
            && init_resp.contains("acq_ms=0"),
        "DirectInput init/acquire failed on hidden window: {init_resp}"
    );

    // Drain any pre-existing buffered events first.
    target.clear_observed();
    target.send_cmd("QUERY_DINPUT_DATA");
    let _ = target.wait_for_event(Duration::from_secs(3), |l| {
        l.starts_with("RESP DINPUT_DATA ")
    });
    target.clear_observed();

    // 2. Hold W (0x57) + VK_RSHIFT (0xA1), press Left mouse button, move relative (42, -18), scroll wheel (+1)
    sess.send_key(0x57, true).expect("W down");
    sess.send_key(0xA1, true).expect("RShift down");
    sess.send_mouse_button(100, 100, MouseButton::Left, true)
        .expect("LMB down");
    sess.send_mouse_relative(42, -18).expect("rel delta");
    sess.send_wheel(1).expect("wheel +1");
    // Wait until UI thread processed those events
    let _ = target.wait_for_event(Duration::from_secs(3), |l| {
        l.contains("EVT KEYDOWN vk=16 scan=0x36")
    });
    std::thread::sleep(Duration::from_millis(40));

    // 3. Query GetDeviceState for keyboard + mouse
    target.clear_observed();
    target.send_cmd("QUERY_DINPUT");
    let st_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP DINPUT_STATE ")
        })
        .unwrap_or_else(|| panic!("missing RESP DINPUT_STATE; observed={:?}", target.observed));
    assert!(
        st_resp.contains("ok=1 hr_p=0 hr_k=0 hr_m=0")
            && st_resp.contains("w=1 rshift=1 lshift=0")
            && st_resp.contains("lx=42 ly=-18 lz=120 b0=1 b1=0"),
        "unexpected DirectInput GetDeviceState: {st_resp}"
    );

    // 4. Second GetDeviceState must observe consumed relative deltas (0, 0, 0) while held keys remain 1
    target.clear_observed();
    target.send_cmd("QUERY_DINPUT");
    let st_resp2 = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP DINPUT_STATE ")
        })
        .unwrap_or_else(|| panic!("missing 2nd RESP DINPUT_STATE"));
    assert!(
        st_resp2.contains("w=1 rshift=1 lshift=0") && st_resp2.contains("lx=0 ly=0 lz=0 b0=1"),
        "mouse relative deltas must be consume-on-read: {st_resp2}"
    );

    // 5. Query buffered GetDeviceData (must contain DIK_W=0x11:0x80, DIK_RSHIFT=0x36:0x80, mouse X/Y/Z/BTN0)
    target.clear_observed();
    target.send_cmd("QUERY_DINPUT_DATA");
    let data_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP DINPUT_DATA ")
        })
        .unwrap_or_else(|| panic!("missing RESP DINPUT_DATA"));
    assert!(
        data_resp.contains("hr_k=0 hr_m=0")
            && data_resp.contains("0x11:0x80")
            && data_resp.contains("0x36:0x80")
            && data_resp.contains("0:42")
            && data_resp.contains("4:-18")
            && data_resp.contains("12:128"),
        "unexpected DirectInput GetDeviceData buffer: {data_resp}"
    );

    sess.release_all().expect("release_all");
    sess.detach();
    target.shutdown_and_verify_exited();
}

fn find_wow64_32bit_example_and_dll() -> (PathBuf, PathBuf) {
    let exe = std::env::current_exe().expect("current test exe");
    let target_dir = exe
        .ancestors()
        .find(|d| d.file_name().and_then(|n| n.to_str()) == Some("target"))
        .expect("locate workspace target/ directory")
        .to_path_buf();

    let is_release = exe
        .components()
        .any(|c| c.as_os_str().to_str() == Some("release"));
    let profiles: [&str; 2] = if is_release {
        ["release", "debug"]
    } else {
        ["debug", "release"]
    };

    let mut found_exe = None;
    let mut found_dll = None;
    for prof in profiles {
        let cand_exe = target_dir
            .join("i686-pc-windows-msvc")
            .join(prof)
            .join("examples")
            .join("wow64_hidden_target.exe");
        let cand_dll = target_dir
            .join("i686-pc-windows-msvc")
            .join(prof)
            .join(DEFAULT_HOOK_DLL_NAME);
        if found_exe.is_none() && cand_exe.is_file() {
            found_exe = Some(cand_exe);
        }
        if found_dll.is_none() && cand_dll.is_file() {
            found_dll = Some(cand_dll);
        }
    }
    let x86_exe = found_exe.unwrap_or_else(|| {
        panic!(
            "32-bit example missing; build with `cargo build --target i686-pc-windows-msvc -p virt-input-host --example wow64_hidden_target`"
        )
    });
    let x86_dll = found_dll.unwrap_or_else(|| {
        panic!(
            "32-bit hook DLL missing; build with `cargo build --target i686-pc-windows-msvc -p virt-input-hook`"
        )
    });
    (x86_exe, x86_dll)
}

#[test]
fn real_process_tier2b_wow64_32bit_target_e2e() {
    let (x86_exe, x86_dll) = find_wow64_32bit_example_and_dll();

    let mut child = Command::new(&x86_exe)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn 32-bit WoW64 hidden target");

    let stdout = child.stdout.take().expect("x86 stdout");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    let mut pid = 0u32;
    let mut hwnd = 0isize;
    let mut arch_bits = 0u32;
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
                } else if let Some(v) = tok.strip_prefix("arch=") {
                    arch_bits = v.parse().expect("arch");
                }
            }
            break;
        }
    }
    let mut target = HiddenTargetProcess {
        child,
        pid,
        hwnd,
        hwnd_b: 0,
        lines_rx: rx,
        observed: Vec::new(),
    };
    assert!(
        pid != 0 && hwnd != 0 && arch_bits == 32,
        "32-bit child READY failed"
    );

    // 1. Verify automatic 32-bit WoW64 detection from 64-bit host!
    assert_eq!(
        detect_process_arch(pid).expect("detect arch"),
        ProcessArch::X86
    );

    // 2. Attach from 64-bit host -> automatically injects 32-bit virt_input_hook.dll!
    let mut cfg = AttachConfig::new(target.pid, target.hwnd);
    cfg.dll_path_x86 = Some(x86_dll.clone());
    cfg.guard_policy = AntiCheatPolicy::TargetOnly;
    cfg.timing = TimingProfile::DesktopUi;
    cfg.coord_space = CoordSpace::Client;

    let sess1 = VirtInputSession::attach(cfg.clone()).expect("attach to 32-bit WoW64 target");
    let st1 = sess1.status();
    assert!(
        st1.attached && st1.active && st1.wndproc_subclassed,
        "{st1:?}"
    );
    assert_eq!(
        st1.dll_arch_bits, 32,
        "expected 32-bit DLL telemetry: {st1:?}"
    );
    assert_eq!(st1.host_generation, 1);
    assert_eq!(st1.dll_generation, 1);

    // 3. Mouse click + Unicode Japanese+emoji text
    sess1
        .send_mouse_click(115, 75, MouseButton::Left)
        .expect("x86 click");
    let sample_text = "WoW64日本語😀";
    sess1
        .send_text_unicode(sample_text)
        .expect("x86 unicode text");
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l == "EVT LBUTTONDOWN cx=115 cy=75"
            })
            .is_some(),
        "32-bit target missed click; observed={:?}",
        target.observed
    );
    let expected_units: Vec<u16> = sample_text.encode_utf16().collect();
    let char_lines = target.wait_for_count(expected_units.len(), Duration::from_secs(3), |l| {
        l.starts_with("EVT CHAR unit=0x")
    });
    assert_eq!(
        parse_char_units(&char_lines, "EVT CHAR unit=0x"),
        sample_text,
        "32-bit target Unicode mismatch"
    );

    // 4. Isolated XInput on 32-bit SysWOW64 XInput1_4.dll
    target.send_cmd("LOAD_XINPUT");
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| l == "RESP XINPUT_LOAD ok=1")
            .is_some(),
        "32-bit XInput load failed"
    );
    let x_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < x_deadline {
        if (sess1.status().hooks_installed_mask & HOOK_MASK_XINPUT) != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_ne!(sess1.status().hooks_installed_mask & HOOK_MASK_XINPUT, 0);
    sess1
        .send_gamepad_state(
            0,
            GamepadState {
                buttons: GAMEPAD_BTN_A | GAMEPAD_BTN_START,
                left_trigger: 120,
                right_trigger: 240,
                thumb_lx: 11_111,
                thumb_ly: -22_222,
                thumb_rx: 0,
                thumb_ry: 0,
            },
        )
        .expect("x86 gamepad");
    target.clear_observed();
    target.send_cmd("QUERY_XINPUT 0");
    let x_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT user=0 ")
        })
        .unwrap_or_else(|| panic!("32-bit RESP XINPUT missing; observed={:?}", target.observed));
    assert!(
        x_resp.contains("rc=0 btns=0x1010 lt=120 rt=240 lx=11111 ly=-22222"),
        "unexpected 32-bit XInput state: {x_resp}"
    );

    // 5. DirectInput on 32-bit SysWOW64 dinput8.dll
    target.clear_observed();
    target.send_cmd("INIT_DINPUT");
    let di_init = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP DINPUT_INIT ")
        })
        .unwrap_or_else(|| panic!("32-bit DINPUT_INIT missing"));
    assert!(di_init.contains("ok=1"), "{di_init}");
    let di_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < di_deadline {
        if (sess1.status().hooks_installed_mask & HOOK_MASK_DINPUT) != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_ne!(sess1.status().hooks_installed_mask & HOOK_MASK_DINPUT, 0);
    sess1.send_key(0x57, true).expect("x86 W down");
    sess1.send_key(0xA1, true).expect("x86 RShift down");
    sess1
        .send_mouse_button(120, 80, MouseButton::Left, true)
        .expect("x86 LMB down");
    sess1.send_mouse_relative(35, -25).expect("x86 rel");
    std::thread::sleep(Duration::from_millis(60));
    target.clear_observed();
    target.send_cmd("QUERY_DINPUT");
    let di_resp = target
        .wait_for_event(Duration::from_secs(3), |l| {
            l.starts_with("RESP DINPUT_STATE ")
        })
        .unwrap_or_else(|| panic!("32-bit DINPUT_STATE missing"));
    assert!(
        di_resp.contains("ok=1 hr_p=0 hr_k=0 hr_m=0")
            && di_resp.contains("w=1 rshift=1 lshift=0")
            && di_resp.contains("lx=35 ly=-25 b0=1"),
        "unexpected 32-bit DirectInput state: {di_resp}"
    );

    // 6. Detach -> same-PID re-attach (generation 2) on 32-bit WoW64 target!
    sess1.detach();
    std::thread::sleep(Duration::from_millis(60));
    target.clear_observed();

    let sess2 = VirtInputSession::attach(cfg).expect("gen 2 re-attach to 32-bit WoW64 target");
    let st2 = sess2.status();
    assert!(st2.attached && st2.active && st2.wndproc_subclassed);
    assert_eq!(st2.dll_arch_bits, 32);
    assert_eq!(st2.host_generation, 2);
    assert_eq!(st2.dll_generation, 2);
    sess2
        .send_mouse_click(222, 111, MouseButton::Left)
        .expect("x86 gen 2 click");
    assert!(
        target
            .wait_for_event(Duration::from_secs(3), |l| {
                l == "EVT LBUTTONDOWN cx=222 cy=111"
            })
            .is_some(),
        "32-bit target missed gen 2 click; observed={:?}",
        target.observed
    );

    sess2.detach();
    target.shutdown_and_verify_exited();
}
