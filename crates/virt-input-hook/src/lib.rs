//! Generic Isolated Virtual Input Hook DLL (`virt_input_hook.dll`).
//!
//! Provides a target window with independent virtual focus, virtual mouse cursor, and virtual
//! keyboard state without touching the host OS physical cursor, foreground window, or physical
//! keyboard.
//!
//! Build options:
//! - Default (`default = []`): pure input isolation hooks only (zero COM / WASAPI / UDP).
//! - `--features wasapi-audio-tap`: adds opt-in Pre-Mute WASAPI `KAUD` v1 audio tapping.

#[cfg(feature = "wasapi-audio-tap")]
pub mod audio_tap;
#[cfg(windows)]
mod dinput_hook;
#[cfg(windows)]
mod xinput_hook;

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
#[cfg_attr(test, allow(dead_code, unused_imports))]
pub(crate) mod win_hook {
    use core::cell::RefCell;
    use core::ffi::c_void;
    use core::mem::{size_of, zeroed};
    use core::ops::Deref;
    use core::ptr::{null, null_mut};
    use core::sync::atomic::{AtomicBool, AtomicIsize, AtomicPtr, AtomicUsize, Ordering};
    use minhook::MinHook;
    use std::collections::VecDeque;
    use std::sync::{Mutex, OnceLock};
    use virt_input_protocol::*;

    type HWND = isize;
    type HMODULE = isize;
    type HANDLE = isize;
    type WPARAM = usize;
    type LPARAM = isize;
    type LRESULT = isize;
    type BOOL = i32;
    type DWORD = u32;
    type UINT = u32;
    type LONG = i32;
    type SHORT = i16;
    type WORD = u16;
    type HRAWINPUT = isize;

    const DLL_PROCESS_ATTACH: DWORD = 1;
    const DLL_PROCESS_DETACH: DWORD = 0;
    const GET_MODULE_HANDLE_EX_FLAG_PIN: DWORD = 0x0000_0001;
    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: DWORD = 0x0000_0004;

    const FILE_MAP_ALL_ACCESS: DWORD = 0x000F_001F;
    const SYNCHRONIZE: DWORD = 0x0010_0000;
    const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
    const GWLP_WNDPROC: i32 = -4;

    const WM_ACTIVATE: UINT = 0x0006;
    const WM_SETFOCUS: UINT = 0x0007;
    const WM_KILLFOCUS: UINT = 0x0008;
    const WM_ACTIVATEAPP: UINT = 0x001C;
    const WM_SETCURSOR: UINT = 0x0020;
    const WM_MOUSEACTIVATE: UINT = 0x0021;
    const WM_NCDESTROY: UINT = 0x0082;
    const WM_NCACTIVATE: UINT = 0x0086;
    const WM_INPUT: UINT = 0x00FF;
    const WM_KEYDOWN: UINT = 0x0100;
    const WM_KEYUP: UINT = 0x0101;
    const WM_CHAR: UINT = 0x0102;
    const WM_SYSKEYDOWN: UINT = 0x0104;
    const WM_SYSKEYUP: UINT = 0x0105;
    const WM_MOUSEMOVE: UINT = 0x0200;
    const WM_LBUTTONDOWN: UINT = 0x0201;
    const WM_LBUTTONUP: UINT = 0x0202;
    const WM_LBUTTONDBLCLK: UINT = 0x0203;
    const WM_RBUTTONDOWN: UINT = 0x0204;
    const WM_RBUTTONUP: UINT = 0x0205;
    const WM_RBUTTONDBLCLK: UINT = 0x0206;
    const WM_MBUTTONDOWN: UINT = 0x0207;
    const WM_MBUTTONUP: UINT = 0x0208;
    const WM_MBUTTONDBLCLK: UINT = 0x0209;
    const WM_MOUSEWHEEL: UINT = 0x020A;
    const WM_XBUTTONDOWN: UINT = 0x020B;
    const WM_XBUTTONUP: UINT = 0x020C;
    const WM_XBUTTONDBLCLK: UINT = 0x020D;
    const WM_MOUSEHWHEEL: UINT = 0x020E;
    const WM_CAPTURECHANGED: UINT = 0x0215;
    const WM_NCMOUSELEAVE: UINT = 0x02A2;
    const WM_MOUSELEAVE: UINT = 0x02A3;
    const HTCLIENT: usize = 1;
    const WM_APP: UINT = 0x8000;
    const WM_VIRT_INPUT_DISPATCH: UINT = WM_APP + 0x5A1C;
    const WM_VIRT_INPUT_ACTIVATE: UINT = WM_APP + 0x5A1D;

    const WA_INACTIVE: usize = 0;
    const WA_ACTIVE: usize = 1;
    const MK_LBUTTON: usize = 0x0001;
    const MK_RBUTTON: usize = 0x0002;
    const MK_SHIFT: usize = 0x0004;
    const MK_CONTROL: usize = 0x0008;
    const MK_MBUTTON: usize = 0x0010;
    const MK_XBUTTON1: usize = 0x0020;
    const MK_XBUTTON2: usize = 0x0040;
    const XBUTTON1: usize = 0x0001;
    const XBUTTON2: usize = 0x0002;
    const VK_LBUTTON: usize = 0x01;
    const VK_RBUTTON: usize = 0x02;
    const VK_MBUTTON: usize = 0x04;
    const VK_XBUTTON1: usize = 0x05;
    const VK_XBUTTON2: usize = 0x06;
    const VK_SHIFT: usize = 0x10;
    const VK_CONTROL: usize = 0x11;
    const VK_MENU: usize = 0x12;
    const VK_LSHIFT: usize = 0xA0;
    const VK_RSHIFT: usize = 0xA1;
    const VK_LCONTROL: usize = 0xA2;
    const VK_RCONTROL: usize = 0xA3;
    const VK_LMENU: usize = 0xA4;
    const VK_RMENU: usize = 0xA5;
    const MAPVK_VK_TO_VSC: UINT = 0;

    const RID_INPUT: UINT = 0x1000_0003;
    const RID_HEADER: UINT = 0x1000_0005;
    const RIM_TYPEMOUSE: DWORD = 0;
    const RIM_TYPEKEYBOARD: DWORD = 1;
    const RIM_INPUT: WPARAM = 0;
    const RI_MOUSE_LEFT_BUTTON_DOWN: WORD = 0x0001;
    const RI_MOUSE_LEFT_BUTTON_UP: WORD = 0x0002;
    const RI_MOUSE_RIGHT_BUTTON_DOWN: WORD = 0x0004;
    const RI_MOUSE_RIGHT_BUTTON_UP: WORD = 0x0008;
    const RI_MOUSE_MIDDLE_BUTTON_DOWN: WORD = 0x0010;
    const RI_MOUSE_MIDDLE_BUTTON_UP: WORD = 0x0020;
    const RI_MOUSE_BUTTON_4_DOWN: WORD = 0x0040;
    const RI_MOUSE_BUTTON_4_UP: WORD = 0x0080;
    const RI_MOUSE_BUTTON_5_DOWN: WORD = 0x0100;
    const RI_MOUSE_BUTTON_5_UP: WORD = 0x0200;
    const RI_MOUSE_WHEEL: WORD = 0x0400;
    const RI_MOUSE_HWHEEL: WORD = 0x0800;
    const RI_KEY_MAKE: WORD = 0x0000;
    const RI_KEY_BREAK: WORD = 0x0001;
    const RI_KEY_E0: WORD = 0x0002;

    /// Capacity of per-thread nested synthetic `WM_INPUT` packet stack (eliminates `static mut`).
    const SYNTH_STACK_CAP: usize = 8;
    const SYNTH_RAWINPUT_HANDLE_BASE: HRAWINPUT = 0x5A1C_0001;
    /// Bounded queue capacity for batched `GetRawInputBuffer` consumers.
    const RAW_BUFFER_QUEUE_CAP: usize = 64;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RAWINPUTDEVICELIST {
        pub h_device: HANDLE,
        pub dw_type: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct POINT {
        pub x: LONG,
        pub y: LONG,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RECT {
        pub left: LONG,
        pub top: LONG,
        pub right: LONG,
        pub bottom: LONG,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RAWINPUTHEADER {
        pub dw_type: DWORD,
        pub dw_size: DWORD,
        pub h_device: HANDLE,
        pub w_param: WPARAM,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RAWMOUSE {
        pub us_flags: WORD,
        pub _pad: WORD,
        pub us_button_flags: WORD,
        pub us_button_data: WORD,
        pub ul_raw_buttons: DWORD,
        pub l_last_x: LONG,
        pub l_last_y: LONG,
        pub ul_extra_information: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RAWKEYBOARD {
        pub make_code: WORD,
        pub flags: WORD,
        pub reserved: WORD,
        pub vkey: WORD,
        pub message: UINT,
        pub extra_information: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub union RAWINPUT_DATA {
        pub mouse: RAWMOUSE,
        pub keyboard: RAWKEYBOARD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RAWINPUT {
        pub header: RAWINPUTHEADER,
        pub data: RAWINPUT_DATA,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleExW(
            dw_flags: DWORD,
            lp_module_name: *const u16,
            ph_module: *mut HMODULE,
        ) -> BOOL;
        fn DisableThreadLibraryCalls(h_lib_module: HMODULE) -> BOOL;
        fn CreateThread(
            lp_thread_attributes: *const c_void,
            dw_stack_size: usize,
            lp_start_address: unsafe extern "system" fn(*mut c_void) -> DWORD,
            lp_parameter: *mut c_void,
            dw_creation_flags: DWORD,
            lp_thread_id: *mut DWORD,
        ) -> HANDLE;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn SetLastError(dw_err_code: DWORD);
        #[cfg(test)]
        fn GetLastError() -> DWORD;
        fn GetCurrentProcessId() -> DWORD;
        fn GetTickCount64() -> u64;
        fn Sleep(dw_milliseconds: DWORD);
        fn OpenFileMappingW(
            dw_desired_access: DWORD,
            b_inherit_handle: BOOL,
            lp_name: *const u16,
        ) -> HANDLE;
        fn MapViewOfFile(
            h_file_mapping_object: HANDLE,
            dw_desired_access: DWORD,
            dw_file_offset_high: DWORD,
            dw_file_offset_low: DWORD,
            dw_number_of_bytes_to_map: usize,
        ) -> *mut c_void;
        fn UnmapViewOfFile(lp_base_address: *const c_void) -> BOOL;
        fn OpenEventW(
            dw_desired_access: DWORD,
            b_inherit_handle: BOOL,
            lp_name: *const u16,
        ) -> HANDLE;
        fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: DWORD) -> DWORD;
    }

    const CWP_SKIPDISABLED: UINT = 0x0002;
    const CWP_SKIPTRANSPARENT: UINT = 0x0004;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsWindow(hwnd: HWND) -> BOOL;
        fn IsChild(h_wnd_parent: HWND, h_wnd: HWND) -> BOOL;
        fn GetWindowRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
        fn GetClientRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
        fn ScreenToClient(hwnd: HWND, lp_point: *mut POINT) -> BOOL;
        fn ClientToScreen(hwnd: HWND, lp_point: *mut POINT) -> BOOL;
        fn MapWindowPoints(
            h_wnd_from: HWND,
            h_wnd_to: HWND,
            lp_points: *mut POINT,
            c_points: UINT,
        ) -> i32;
        fn ChildWindowFromPointEx(hwnd: HWND, pt: POINT, flags: UINT) -> HWND;
        #[cfg(target_pointer_width = "64")]
        fn GetWindowLongPtrW(hwnd: HWND, n_index: i32) -> isize;
        #[cfg(target_pointer_width = "64")]
        fn SetWindowLongPtrW(hwnd: HWND, n_index: i32, dw_new_long: isize) -> isize;
        #[cfg(target_pointer_width = "32")]
        #[link_name = "GetWindowLongW"]
        fn GetWindowLongPtrW(hwnd: HWND, n_index: i32) -> isize;
        #[cfg(target_pointer_width = "32")]
        #[link_name = "SetWindowLongW"]
        fn SetWindowLongPtrW(hwnd: HWND, n_index: i32, dw_new_long: isize) -> isize;
        fn CallWindowProcW(
            lp_prev_wnd_func: isize,
            hwnd: HWND,
            msg: UINT,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT;
        fn DefWindowProcW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
        fn PostMessageW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> BOOL;
        fn SendMessageW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
        fn MapVirtualKeyW(u_code: UINT, u_map_type: UINT) -> UINT;
        fn GetRawInputDeviceList(
            p_raw_input_device_list: *mut RAWINPUTDEVICELIST,
            pui_num_devices: *mut UINT,
            cb_size: UINT,
        ) -> UINT;
        #[cfg(test)]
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
            h_menu: HANDLE,
            h_instance: HMODULE,
            lp_param: *mut c_void,
        ) -> HWND;
        #[cfg(test)]
        fn DestroyWindow(hwnd: HWND) -> BOOL;
    }

    // Global hook & SHM lifecycle state (all atomic / mutex-guarded; zero `static mut`).
    static SHM_PTR: AtomicPtr<SharedVirtInputState> = AtomicPtr::new(null_mut());
    static SHM_CLOSING: AtomicBool = AtomicBool::new(false);
    static IN_FLIGHT_DETOURS: AtomicUsize = AtomicUsize::new(0);
    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static SUBCLASSED_HWND: AtomicIsize = AtomicIsize::new(0);
    /// Per-HWND original `WndProc` table so overlay chains and retargeting never clobber
    /// another window's original procedure or re-subclass an already-hooked HWND.
    static WNDPROC_MAP: Mutex<Vec<(HWND, isize)>> = Mutex::new(Vec::new());
    /// Serializes `ensure_wndproc_subclassed` and `safe_unsubclass_window` across UI and worker
    /// threads; NEVER held across `CallWindowProcW` or `PostMessageW`.
    static SUBCLASS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    static MOUSE_RAW_DEVICE: AtomicIsize = AtomicIsize::new(0x10001);
    static KEYBOARD_RAW_DEVICE: AtomicIsize = AtomicIsize::new(0x10002);
    static LATE_ACTIVATE_SENT: AtomicBool = AtomicBool::new(false);

    fn subclass_lock() -> &'static Mutex<()> {
        SUBCLASS_LOCK.get_or_init(|| Mutex::new(()))
    }

    fn lookup_orig_wndproc(hwnd: HWND) -> isize {
        let map = WNDPROC_MAP
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.iter()
            .find_map(|&(h, orig)| (h == hwnd).then_some(orig))
            .unwrap_or(0)
    }

    fn set_orig_wndproc(hwnd: HWND, orig: isize) {
        let mut map = WNDPROC_MAP
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = map.iter_mut().find(|(h, _)| *h == hwnd) {
            entry.1 = orig;
        } else {
            map.push((hwnd, orig));
        }
    }

    fn remove_orig_wndproc(hwnd: HWND) -> isize {
        let mut map = WNDPROC_MAP
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(pos) = map.iter().position(|(h, _)| *h == hwnd) {
            map.swap_remove(pos).1
        } else {
            0
        }
    }

    // Thread-local re-entrant stack of synthetic RawInput packets (eliminates `static mut` UB).
    thread_local! {
        static SYNTH_RAWINPUT_STACK: RefCell<[Option<RAWINPUT>; SYNTH_STACK_CAP]> =
            const { RefCell::new([None; SYNTH_STACK_CAP]) };
    }

    // Bounded lock-protected queue of synthetic RawInput packets for `GetRawInputBuffer` consumers.
    static RAW_BUFFER_QUEUE: OnceLock<Mutex<VecDeque<RAWINPUT>>> = OnceLock::new();

    fn raw_buffer_queue() -> &'static Mutex<VecDeque<RAWINPUT>> {
        RAW_BUFFER_QUEUE.get_or_init(|| Mutex::new(VecDeque::with_capacity(RAW_BUFFER_QUEUE_CAP)))
    }

    fn enqueue_raw_buffer_pkt(pkt: RAWINPUT) {
        let mut q = raw_buffer_queue()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while q.len() >= RAW_BUFFER_QUEUE_CAP {
            q.pop_front();
        }
        q.push_back(pkt);
    }

    fn clear_raw_buffer_queue() {
        if let Some(m) = RAW_BUFFER_QUEUE.get() {
            let mut q = m.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            q.clear();
        }
    }

    #[inline]
    fn rawinput_aligned_size(dw_size: u32) -> usize {
        let align = size_of::<usize>();
        ((dw_size as usize) + (align - 1)) & !(align - 1)
    }

    // Original Win32 trampolines populated by MinHook before enabling hooks.
    static ORIG_GET_FOREGROUND_WINDOW: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_ACTIVE_WINDOW: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_FOCUS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_CURSOR_POS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_PHYS_CURSOR_POS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_SET_CURSOR_POS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_CLIP_CURSOR: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_CLIP_CURSOR: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_ASYNC_KEY_STATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_KEY_STATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_KEYBOARD_STATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_RAW_INPUT_DATA: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_RAW_INPUT_BUFFER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_WINDOW_FROM_POINT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_TRACK_MOUSE_EVENT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_SET_CAPTURE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_CAPTURE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_RELEASE_CAPTURE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_GET_MESSAGE_POS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_IS_WINDOW_VISIBLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_IS_ICONIC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static VIRTUAL_CAPTURE_HWND: AtomicIsize = AtomicIsize::new(0);
    static VIRTUAL_FOCUS_HWND: AtomicIsize = AtomicIsize::new(0);

    type FnGetHwnd = unsafe extern "system" fn() -> HWND;
    type FnGetDword = unsafe extern "system" fn() -> DWORD;
    type FnBoolHwnd = unsafe extern "system" fn(HWND) -> BOOL;
    type FnGetCursorPos = unsafe extern "system" fn(*mut POINT) -> BOOL;
    type FnSetCursorPos = unsafe extern "system" fn(i32, i32) -> BOOL;
    type FnClipCursor = unsafe extern "system" fn(*const RECT) -> BOOL;
    type FnGetClipCursor = unsafe extern "system" fn(*mut RECT) -> BOOL;
    type FnGetKeyState = unsafe extern "system" fn(i32) -> SHORT;
    type FnGetKeyboardState = unsafe extern "system" fn(*mut u8) -> BOOL;
    type FnGetRawInputData =
        unsafe extern "system" fn(HRAWINPUT, UINT, *mut c_void, *mut UINT, UINT) -> UINT;
    type FnGetRawInputBuffer = unsafe extern "system" fn(*mut c_void, *mut UINT, UINT) -> UINT;
    type FnWindowFromPoint = unsafe extern "system" fn(POINT) -> HWND;
    type FnTrackMouseEvent = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnSetCapture = unsafe extern "system" fn(HWND) -> HWND;
    type FnReleaseCapture = unsafe extern "system" fn() -> BOOL;

    /// RAII guard preventing `UnmapViewOfFile` while any detour or WndProc reads `SHM_PTR`.
    pub(crate) struct ShmGuard {
        ptr: *const SharedVirtInputState,
    }

    impl Deref for ShmGuard {
        type Target = SharedVirtInputState;

        #[inline]
        fn deref(&self) -> &Self::Target {
            // SAFETY: `IN_FLIGHT_DETOURS` was incremented with `SeqCst` while `SHM_CLOSING == false`
            // and before loading `SHM_PTR`; shutdown only unmaps once `IN_FLIGHT_DETOURS == 0`.
            unsafe { &*self.ptr }
        }
    }

    impl Drop for ShmGuard {
        #[inline]
        fn drop(&mut self) {
            IN_FLIGHT_DETOURS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[inline]
    fn acquire_shm_guard(require_active: bool) -> Option<ShmGuard> {
        if SHM_CLOSING.load(Ordering::SeqCst) {
            return None;
        }
        IN_FLIGHT_DETOURS.fetch_add(1, Ordering::SeqCst);
        if SHM_CLOSING.load(Ordering::SeqCst) {
            IN_FLIGHT_DETOURS.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let ptr = SHM_PTR.load(Ordering::Acquire);
        if ptr.is_null() {
            IN_FLIGHT_DETOURS.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let guard = ShmGuard { ptr };
        if !guard.is_valid() {
            return None;
        }
        if require_active && guard.active.load(Ordering::Acquire) != 1 {
            return None;
        }
        Some(guard)
    }

    #[inline]
    fn active_shm() -> Option<ShmGuard> {
        acquire_shm_guard(true)
    }

    #[inline]
    pub(crate) fn active_shm_for_ext() -> Option<ShmGuard> {
        active_shm()
    }

    #[inline]
    fn active_target_hwnd() -> Option<(ShmGuard, HWND)> {
        let shm = active_shm()?;
        let hwnd = u64_to_hwnd(shm.target_hwnd.load(Ordering::Acquire));
        if hwnd != 0 { Some((shm, hwnd)) } else { None }
    }

    #[inline]
    fn synth_rawinput_slot_index(h: HRAWINPUT) -> Option<usize> {
        let offset = h.checked_sub(SYNTH_RAWINPUT_HANDLE_BASE)?;
        if offset >= 0 && (offset as usize) < SYNTH_STACK_CAP {
            Some(offset as usize)
        } else {
            None
        }
    }

    struct SynthRawInputSlotGuard {
        idx: usize,
    }

    impl Drop for SynthRawInputSlotGuard {
        fn drop(&mut self) {
            let _ = SYNTH_RAWINPUT_STACK.try_with(|cell| {
                if let Ok(mut slots) = cell.try_borrow_mut() {
                    slots[self.idx] = None;
                }
            });
        }
    }

    fn push_synth_rawinput(pkt: RAWINPUT) -> Option<(HRAWINPUT, SynthRawInputSlotGuard)> {
        SYNTH_RAWINPUT_STACK
            .try_with(|cell| {
                let mut slots = cell.try_borrow_mut().ok()?;
                let (idx, slot) = slots.iter_mut().enumerate().find(|(_, s)| s.is_none())?;
                *slot = Some(pkt);
                Some((
                    SYNTH_RAWINPUT_HANDLE_BASE + idx as isize,
                    SynthRawInputSlotGuard { idx },
                ))
            })
            .ok()
            .flatten()
    }

    fn read_synth_rawinput(h: HRAWINPUT) -> Option<RAWINPUT> {
        let idx = synth_rawinput_slot_index(h)?;
        SYNTH_RAWINPUT_STACK
            .try_with(|cell| cell.try_borrow().ok().and_then(|slots| slots[idx]))
            .ok()
            .flatten()
    }

    #[inline]
    fn make_lparam(x: i32, y: i32) -> LPARAM {
        let lx = (x as i16 as u16) as usize;
        let ly = (y as i16 as u16) as usize;
        (lx | (ly << 16)) as LPARAM
    }

    #[inline]
    fn mouse_wparam_from_shm(shm: &SharedVirtInputState) -> WPARAM {
        let mut wp: WPARAM = 0;
        if (shm.key_states[VK_LBUTTON].load(Ordering::Relaxed) & 0x80) != 0 {
            wp |= MK_LBUTTON;
        }
        if (shm.key_states[VK_RBUTTON].load(Ordering::Relaxed) & 0x80) != 0 {
            wp |= MK_RBUTTON;
        }
        if (shm.key_states[VK_MBUTTON].load(Ordering::Relaxed) & 0x80) != 0 {
            wp |= MK_MBUTTON;
        }
        if (shm.key_states[VK_XBUTTON1].load(Ordering::Relaxed) & 0x80) != 0 {
            wp |= MK_XBUTTON1;
        }
        if (shm.key_states[VK_XBUTTON2].load(Ordering::Relaxed) & 0x80) != 0 {
            wp |= MK_XBUTTON2;
        }
        if (shm.read_key_state(VK_SHIFT as i32) & 0x80) != 0 {
            wp |= MK_SHIFT;
        }
        if (shm.read_key_state(VK_CONTROL as i32) & 0x80) != 0 {
            wp |= MK_CONTROL;
        }
        wp
    }

    #[inline]
    fn is_extended_vk(vk: u32) -> bool {
        matches!(
            vk,
            0x21..=0x28 | 0x2D | 0x2E | 0x5B | 0x5C | 0x5D | 0x6F | 0x90 | 0xA3 | 0xA5
        )
    }

    /// Maps left/right modifier VKs to `(wm_vk, scan_code, force_extended)` matching real Windows
    /// `WM_KEYDOWN`/`WM_KEYUP` & `RAWKEYBOARD` semantics (`RShift = 0x36`, `RCtrl = 0x1D + E0`,
    /// `RAlt = 0x38 + E0`).
    #[inline]
    fn canonical_modifier_wm_vk_and_scan(vk: u32, scan_hint: i32) -> (u32, i32, bool) {
        match vk as usize {
            VK_CONTROL | VK_LCONTROL => (
                VK_CONTROL as u32,
                if scan_hint > 0 { scan_hint } else { 0x1D },
                false,
            ),
            VK_RCONTROL => (
                VK_CONTROL as u32,
                if scan_hint > 0 { scan_hint } else { 0x1D },
                true,
            ),
            VK_SHIFT | VK_LSHIFT => (
                VK_SHIFT as u32,
                if scan_hint > 0 { scan_hint } else { 0x2A },
                false,
            ),
            VK_RSHIFT => (
                VK_SHIFT as u32,
                if scan_hint > 0 { scan_hint } else { 0x36 },
                false,
            ),
            VK_MENU | VK_LMENU => (
                VK_MENU as u32,
                if scan_hint > 0 { scan_hint } else { 0x38 },
                false,
            ),
            VK_RMENU => (
                VK_MENU as u32,
                if scan_hint > 0 { scan_hint } else { 0x38 },
                true,
            ),
            _ => (vk, scan_hint, is_extended_vk(vk)),
        }
    }

    #[inline]
    fn build_key_lparam(
        vk: u32,
        scan_hint: i32,
        ext: bool,
        is_up: bool,
        is_syskey: bool,
    ) -> LPARAM {
        let scan = if scan_hint > 0 {
            (scan_hint as u32) & 0xFF
        } else {
            // SAFETY: Pure Win32 VK-to-scancode lookup with no pointer arguments.
            (unsafe { MapVirtualKeyW(vk, MAPVK_VK_TO_VSC) }) & 0xFF
        };
        let mut lp: u32 = 1 | (scan << 16);
        if ext || is_extended_vk(vk) {
            lp |= 1 << 24;
        }
        if is_syskey {
            lp |= 1 << 29;
        }
        if is_up {
            lp |= 0xC000_0000;
        }
        lp as usize as LPARAM
    }

    /// Resolves `(arg0, arg1)` in the coordinate space specified by `flags` into
    /// `(screen_x, screen_y, client_x, client_y)` inside the target process's own DPI context.
    fn resolve_mouse_coords(hwnd: HWND, flags: u32, arg0: i32, arg1: i32) -> (i32, i32, i32, i32) {
        match flags & EVT_FLAG_COORD_SPACE_MASK {
            EVT_FLAG_COORD_CLIENT => {
                let mut screen = POINT { x: arg0, y: arg1 };
                // SAFETY: `screen` is a valid stack `POINT`; `ClientToScreen` handles invalid HWND.
                unsafe { ClientToScreen(hwnd, &mut screen) };
                (screen.x, screen.y, arg0, arg1)
            }
            EVT_FLAG_COORD_NORMALIZED_Q16 => {
                let mut rc: RECT = RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                // SAFETY: `rc` is a valid stack `RECT`.
                let ok = unsafe { GetClientRect(hwnd, &mut rc) };
                let (cx, cy) = if ok != 0 {
                    let w = (rc.right - rc.left).max(1);
                    let h = (rc.bottom - rc.top).max(1);
                    (
                        decode_normalized_q16(arg0, w),
                        decode_normalized_q16(arg1, h),
                    )
                } else {
                    (0, 0)
                };
                let mut screen = POINT { x: cx, y: cy };
                // SAFETY: `screen` is a valid stack `POINT`.
                unsafe { ClientToScreen(hwnd, &mut screen) };
                (screen.x, screen.y, cx, cy)
            }
            _ => {
                let mut client = POINT { x: arg0, y: arg1 };
                // SAFETY: `client` is a valid stack `POINT`.
                unsafe { ScreenToClient(hwnd, &mut client) };
                (arg0, arg1, client.x, client.y)
            }
        }
    }

    // =========================================================================
    // Detour Functions (Zero host interference when active == 1; 100% passthrough when 0)
    // =========================================================================

    unsafe extern "system" fn detour_get_foreground_window() -> HWND {
        if let Some((_, hwnd)) = active_target_hwnd() {
            return hwnd;
        }
        let orig = ORIG_GET_FOREGROUND_WINDOW.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetForegroundWindow`'s ABI.
            let f: FnGetHwnd = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding call to original Win32 API.
            return unsafe { f() };
        }
        0
    }

    unsafe extern "system" fn detour_get_active_window() -> HWND {
        if let Some((_, hwnd)) = active_target_hwnd() {
            return hwnd;
        }
        let orig = ORIG_GET_ACTIVE_WINDOW.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetActiveWindow`'s ABI.
            let f: FnGetHwnd = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding call to original Win32 API.
            return unsafe { f() };
        }
        0
    }

    #[inline]
    fn is_target_or_child(hwnd: HWND, target: HWND) -> bool {
        if hwnd == 0 || target == 0 {
            return false;
        }
        if hwnd == target {
            return true;
        }
        // SAFETY: `IsChild` safely validates arbitrary `HWND` values.
        unsafe { IsChild(target, hwnd) != 0 }
    }

    /// Walks down nested child windows at `(client_x, client_y)` inside `parent` without skipping
    /// invisible windows (so child controls of `SW_HIDE` / offscreen parents still hit-test).
    fn resolve_deepest_child(parent: HWND, client_x: i32, client_y: i32) -> (HWND, i32, i32) {
        let mut cur = parent;
        let mut pt = POINT {
            x: client_x,
            y: client_y,
        };
        for _ in 0..8 {
            // SAFETY: `ChildWindowFromPointEx` safely checks children of `cur` using value `POINT`.
            let child =
                unsafe { ChildWindowFromPointEx(cur, pt, CWP_SKIPDISABLED | CWP_SKIPTRANSPARENT) };
            if child == 0 || child == cur {
                break;
            }
            // SAFETY: Converting `pt` from `cur` client space into `child` client space.
            unsafe { MapWindowPoints(cur, child, &mut pt, 1) };
            cur = child;
        }
        (cur, pt.x, pt.y)
    }

    #[inline]
    fn route_child_windows_enabled(shm: &SharedVirtInputState) -> bool {
        (shm.reserved_flags.load(Ordering::Acquire) & SHM_FLAG_ROUTE_CHILD_WINDOWS) != 0
    }

    #[inline]
    fn active_child_focus_hwnd(shm: &SharedVirtInputState, parent: HWND) -> Option<HWND> {
        if !route_child_windows_enabled(shm) {
            return None;
        }
        let vf = VIRTUAL_FOCUS_HWND.load(Ordering::Acquire);
        // SAFETY: `IsWindow` & `IsChild` safely validate arbitrary `HWND` values.
        if vf != 0 && vf != parent && unsafe { IsWindow(vf) != 0 && IsChild(parent, vf) != 0 } {
            Some(vf)
        } else {
            None
        }
    }

    unsafe extern "system" fn detour_get_focus() -> HWND {
        if let Some((shm, hwnd)) = active_target_hwnd() {
            if let Some(child_focus) = active_child_focus_hwnd(&shm, hwnd) {
                return child_focus;
            }
            return hwnd;
        }
        let orig = ORIG_GET_FOCUS.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetFocus`'s ABI.
            let f: FnGetHwnd = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding call to original Win32 API.
            return unsafe { f() };
        }
        0
    }

    unsafe extern "system" fn detour_get_cursor_pos(lp_point: *mut POINT) -> BOOL {
        if let Some(shm) = active_shm() {
            if !lp_point.is_null() {
                // SAFETY: Caller passed a non-null writable `POINT*` per `GetCursorPos` contract.
                unsafe {
                    (*lp_point).x = shm.cursor_screen_x.load(Ordering::Acquire);
                    (*lp_point).y = shm.cursor_screen_y.load(Ordering::Acquire);
                }
                return 1;
            }
            return 0;
        }
        let orig = ORIG_GET_CURSOR_POS.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetCursorPos`'s ABI.
            let f: FnGetCursorPos = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original pointer argument unchanged.
            return unsafe { f(lp_point) };
        }
        0
    }

    unsafe extern "system" fn detour_get_phys_cursor_pos(lp_point: *mut POINT) -> BOOL {
        if let Some(shm) = active_shm() {
            if !lp_point.is_null() {
                // SAFETY: Caller passed a non-null writable `POINT*` per Win32 contract.
                unsafe {
                    (*lp_point).x = shm.cursor_screen_x.load(Ordering::Acquire);
                    (*lp_point).y = shm.cursor_screen_y.load(Ordering::Acquire);
                }
                return 1;
            }
            return 0;
        }
        let orig = ORIG_GET_PHYS_CURSOR_POS.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetPhysicalCursorPos`'s ABI.
            let f: FnGetCursorPos = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original pointer argument unchanged.
            return unsafe { f(lp_point) };
        }
        0
    }

    unsafe extern "system" fn detour_set_cursor_pos(x: i32, y: i32) -> BOOL {
        if let Some(shm) = active_shm() {
            shm.cursor_screen_x.store(x, Ordering::Release);
            shm.cursor_screen_y.store(y, Ordering::Release);
            return 1;
        }
        let orig = ORIG_SET_CURSOR_POS.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `SetCursorPos`'s ABI.
            let f: FnSetCursorPos = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding scalar arguments unchanged.
            return unsafe { f(x, y) };
        }
        0
    }

    unsafe extern "system" fn detour_clip_cursor(lp_rect: *const RECT) -> BOOL {
        if let Some(shm) = active_shm() {
            if !lp_rect.is_null() {
                // SAFETY: Caller passed a valid readable `RECT*` per `ClipCursor` contract.
                let rc = unsafe { *lp_rect };
                shm.clip_rect_left.store(rc.left, Ordering::Release);
                shm.clip_rect_top.store(rc.top, Ordering::Release);
                shm.clip_rect_right.store(rc.right, Ordering::Release);
                shm.clip_rect_bottom.store(rc.bottom, Ordering::Release);
                shm.clip_rect_active.store(1, Ordering::Release);
            } else {
                shm.clip_rect_active.store(0, Ordering::Release);
            }
            // Never trap the host's physical mouse cursor.
            return 1;
        }
        let orig = ORIG_CLIP_CURSOR.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `ClipCursor`'s ABI.
            let f: FnClipCursor = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original pointer argument unchanged.
            return unsafe { f(lp_rect) };
        }
        0
    }

    unsafe extern "system" fn detour_get_clip_cursor(lp_rect: *mut RECT) -> BOOL {
        if let Some((shm, hwnd)) = active_target_hwnd() {
            if !lp_rect.is_null() {
                if shm.clip_rect_active.load(Ordering::Acquire) == 1 {
                    // SAFETY: Caller passed a non-null writable `RECT*`.
                    unsafe {
                        (*lp_rect).left = shm.clip_rect_left.load(Ordering::Acquire);
                        (*lp_rect).top = shm.clip_rect_top.load(Ordering::Acquire);
                        (*lp_rect).right = shm.clip_rect_right.load(Ordering::Acquire);
                        (*lp_rect).bottom = shm.clip_rect_bottom.load(Ordering::Acquire);
                    }
                    return 1;
                }
                // SAFETY: `lp_rect` is non-null and writable per Win32 contract.
                if unsafe { GetWindowRect(hwnd, lp_rect) } != 0 {
                    return 1;
                }
                // SAFETY: Fallback bounds written to non-null `lp_rect`.
                unsafe {
                    (*lp_rect).left = 0;
                    (*lp_rect).top = 0;
                    (*lp_rect).right = 1600;
                    (*lp_rect).bottom = 900;
                }
                return 1;
            }
            return 0;
        }
        let orig = ORIG_GET_CLIP_CURSOR.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetClipCursor`'s ABI.
            let f: FnGetClipCursor = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original pointer argument unchanged.
            return unsafe { f(lp_rect) };
        }
        0
    }

    unsafe extern "system" fn detour_get_async_key_state(vkey: i32) -> SHORT {
        if let Some(shm) = active_shm() {
            let down = (shm.read_key_state(vkey) & 0x80) != 0;
            let latched = shm.consume_key_latched(vkey);
            let mut out: u16 = 0;
            if down {
                out |= 0x8000;
            }
            if latched {
                out |= 0x0001;
            }
            return out as SHORT;
        }
        let orig = ORIG_GET_ASYNC_KEY_STATE.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetAsyncKeyState`'s ABI.
            let f: FnGetKeyState = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding scalar argument unchanged.
            return unsafe { f(vkey) };
        }
        0
    }

    unsafe extern "system" fn detour_get_key_state(vkey: i32) -> SHORT {
        if let Some(shm) = active_shm() {
            let state = shm.read_key_state(vkey);
            let mut out: u16 = 0;
            if (state & 0x80) != 0 {
                out |= 0x8000;
            }
            if (state & 0x01) != 0 {
                out |= 0x0001;
            }
            return out as SHORT;
        }
        let orig = ORIG_GET_KEY_STATE.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetKeyState`'s ABI.
            let f: FnGetKeyState = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding scalar argument unchanged.
            return unsafe { f(vkey) };
        }
        0
    }

    unsafe extern "system" fn detour_get_keyboard_state(lp_key_state: *mut u8) -> BOOL {
        if let Some(shm) = active_shm() {
            if !lp_key_state.is_null() {
                for vk in 0..256 {
                    let s = shm.read_key_state(vk as i32);
                    // SAFETY: `GetKeyboardState` requires a writable 256-byte buffer.
                    unsafe {
                        *lp_key_state.add(vk) = s;
                    }
                }
                return 1;
            }
            return 0;
        }
        let orig = ORIG_GET_KEYBOARD_STATE.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetKeyboardState`'s ABI.
            let f: FnGetKeyboardState = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original pointer argument unchanged.
            return unsafe { f(lp_key_state) };
        }
        0
    }

    unsafe extern "system" fn detour_get_raw_input_data(
        h_raw_input: HRAWINPUT,
        ui_command: UINT,
        p_data: *mut c_void,
        pcb_size: *mut UINT,
        cb_size_header: UINT,
    ) -> UINT {
        if let Some(pkt) = read_synth_rawinput(h_raw_input) {
            if pcb_size.is_null() {
                return u32::MAX;
            }
            let needed = match ui_command {
                RID_HEADER => size_of::<RAWINPUTHEADER>() as UINT,
                RID_INPUT => pkt.header.dw_size.min(size_of::<RAWINPUT>() as UINT),
                _ => return u32::MAX,
            };
            if p_data.is_null() {
                // SAFETY: `pcb_size` was checked non-null above.
                unsafe { *pcb_size = needed };
                return 0;
            }
            // SAFETY: `pcb_size` is non-null and holds caller-provided buffer capacity.
            let avail = unsafe { *pcb_size };
            if avail < needed {
                // SAFETY: `pcb_size` is non-null; report required size and
                // `ERROR_INSUFFICIENT_BUFFER` per Win32 `GetRawInputData` contract.
                unsafe {
                    *pcb_size = needed;
                    SetLastError(ERROR_INSUFFICIENT_BUFFER);
                }
                return u32::MAX;
            }
            // SAFETY: `pkt` is a stack-owned `RAWINPUT` with `needed <= size_of::<RAWINPUT>()`,
            // and `p_data` has at least `avail >= needed` writable bytes guaranteed by caller.
            unsafe {
                let src = (&pkt as *const RAWINPUT) as *const u8;
                core::ptr::copy_nonoverlapping(src, p_data as *mut u8, needed as usize);
                *pcb_size = needed;
            }
            return needed;
        }
        let orig = ORIG_GET_RAW_INPUT_DATA.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetRawInputData`'s ABI.
            let f: FnGetRawInputData = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original arguments unchanged.
            return unsafe { f(h_raw_input, ui_command, p_data, pcb_size, cb_size_header) };
        }
        u32::MAX
    }

    unsafe extern "system" fn detour_get_raw_input_buffer(
        p_data: *mut c_void,
        pcb_size: *mut UINT,
        cb_size_header: UINT,
    ) -> UINT {
        if active_shm().is_some() {
            if pcb_size.is_null() || cb_size_header != size_of::<RAWINPUTHEADER>() as UINT {
                return u32::MAX;
            }
            let mut q = raw_buffer_queue()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if p_data.is_null() {
                let total: usize = q
                    .iter()
                    .map(|p| {
                        rawinput_aligned_size(p.header.dw_size.min(size_of::<RAWINPUT>() as u32))
                    })
                    .sum();
                // SAFETY: `pcb_size` was checked non-null above.
                unsafe { *pcb_size = total.max(size_of::<RAWINPUT>()) as UINT };
                return 0;
            }
            if q.is_empty() {
                return 0;
            }
            // SAFETY: `pcb_size` is non-null and holds caller-provided buffer byte capacity.
            let avail = unsafe { *pcb_size } as usize;
            let first_step = q
                .front()
                .map(|p| rawinput_aligned_size(p.header.dw_size.min(size_of::<RAWINPUT>() as u32)))
                .unwrap_or(size_of::<RAWINPUT>());
            if avail < first_step {
                // SAFETY: Reporting required byte size and `ERROR_INSUFFICIENT_BUFFER` per Win32 contract.
                unsafe {
                    *pcb_size = first_step as UINT;
                    SetLastError(ERROR_INSUFFICIENT_BUFFER);
                }
                return u32::MAX;
            }
            let mut offset = 0usize;
            let mut count = 0u32;
            while let Some(front) = q.front() {
                let pkt_sz = (front.header.dw_size as usize).min(size_of::<RAWINPUT>());
                let step = rawinput_aligned_size(pkt_sz as u32);
                if offset + step > avail {
                    break;
                }
                let Some(pkt) = q.pop_front() else {
                    break;
                };
                // SAFETY: `offset + step <= avail`, `pkt_sz <= size_of::<RAWINPUT>()`, and caller
                // guarantees `p_data` points to `avail` writable bytes.
                unsafe {
                    let dst = (p_data as *mut u8).add(offset);
                    let src = (&pkt as *const RAWINPUT) as *const u8;
                    core::ptr::copy_nonoverlapping(src, dst, pkt_sz);
                    if step > pkt_sz {
                        core::ptr::write_bytes(dst.add(pkt_sz), 0, step - pkt_sz);
                    }
                }
                offset += step;
                count += 1;
            }
            return count;
        }
        let orig = ORIG_GET_RAW_INPUT_BUFFER.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetRawInputBuffer`'s ABI.
            let f: FnGetRawInputBuffer = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original arguments unchanged.
            return unsafe { f(p_data, pcb_size, cb_size_header) };
        }
        u32::MAX
    }

    unsafe extern "system" fn detour_window_from_point(pt: POINT) -> HWND {
        if let Some((shm, hwnd)) = active_target_hwnd() {
            // SAFETY: `RECT` is all-primitive integers where zeroed is valid.
            let mut rc: RECT = unsafe { zeroed() };
            // SAFETY: `rc` is a valid writable stack `RECT`.
            if unsafe { GetWindowRect(hwnd, &mut rc) } != 0
                && pt.x >= rc.left
                && pt.x <= rc.right
                && pt.y >= rc.top
                && pt.y <= rc.bottom
            {
                if route_child_windows_enabled(&shm) {
                    let mut cpt = pt;
                    // SAFETY: `cpt` is a valid stack `POINT`.
                    unsafe { ScreenToClient(hwnd, &mut cpt) };
                    let (child, _, _) = resolve_deepest_child(hwnd, cpt.x, cpt.y);
                    return child;
                }
                return hwnd;
            }
        }
        let orig = ORIG_WINDOW_FROM_POINT.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `WindowFromPoint`'s ABI.
            let f: FnWindowFromPoint = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding value argument unchanged.
            return unsafe { f(pt) };
        }
        0
    }

    unsafe extern "system" fn detour_get_message_pos() -> DWORD {
        if let Some(shm) = active_shm() {
            let x = shm.cursor_screen_x.load(Ordering::Acquire);
            let y = shm.cursor_screen_y.load(Ordering::Acquire);
            let lx = (x as i16 as u16) as u32;
            let ly = (y as i16 as u16) as u32;
            return lx | (ly << 16);
        }
        let orig = ORIG_GET_MESSAGE_POS.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetMessagePos`'s ABI.
            let f: FnGetDword = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding call to original Win32 API.
            return unsafe { f() };
        }
        0
    }

    unsafe extern "system" fn detour_is_window_visible(hwnd: HWND) -> BOOL {
        if let Some((shm, target)) = active_target_hwnd()
            && (shm.reserved_flags.load(Ordering::Acquire) & SHM_FLAG_SPOOF_WINDOW_VISIBILITY) != 0
            && is_target_or_child(hwnd, target)
        {
            return 1;
        }
        let orig = ORIG_IS_WINDOW_VISIBLE.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `IsWindowVisible`'s ABI.
            let f: FnBoolHwnd = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding handle argument unchanged.
            return unsafe { f(hwnd) };
        }
        0
    }

    unsafe extern "system" fn detour_is_iconic(hwnd: HWND) -> BOOL {
        if let Some((shm, target)) = active_target_hwnd()
            && (shm.reserved_flags.load(Ordering::Acquire) & SHM_FLAG_SPOOF_WINDOW_VISIBILITY) != 0
            && is_target_or_child(hwnd, target)
        {
            return 0;
        }
        let orig = ORIG_IS_ICONIC.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `IsIconic`'s ABI.
            let f: FnBoolHwnd = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding handle argument unchanged.
            return unsafe { f(hwnd) };
        }
        0
    }

    unsafe extern "system" fn detour_track_mouse_event(lp_event_track: *mut c_void) -> BOOL {
        if active_shm().is_some() {
            return 1;
        }
        let orig = ORIG_TRACK_MOUSE_EVENT.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `TrackMouseEvent`'s ABI.
            let f: FnTrackMouseEvent = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original pointer argument unchanged.
            return unsafe { f(lp_event_track) };
        }
        0
    }

    unsafe extern "system" fn detour_set_capture(hwnd: HWND) -> HWND {
        if active_shm().is_some() {
            return VIRTUAL_CAPTURE_HWND.swap(hwnd, Ordering::AcqRel);
        }
        let orig = ORIG_SET_CAPTURE.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `SetCapture`'s ABI.
            let f: FnSetCapture = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding handle argument unchanged.
            return unsafe { f(hwnd) };
        }
        0
    }

    unsafe extern "system" fn detour_get_capture() -> HWND {
        if active_shm().is_some() {
            return VIRTUAL_CAPTURE_HWND.load(Ordering::Acquire);
        }
        let orig = ORIG_GET_CAPTURE.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetCapture`'s ABI.
            let f: FnGetHwnd = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding call to original Win32 API.
            return unsafe { f() };
        }
        0
    }

    unsafe extern "system" fn detour_release_capture() -> BOOL {
        if active_shm().is_some() {
            VIRTUAL_CAPTURE_HWND.store(0, Ordering::Release);
            return 1;
        }
        let orig = ORIG_RELEASE_CAPTURE.load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `ReleaseCapture`'s ABI.
            let f: FnReleaseCapture = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding call to original Win32 API.
            return unsafe { f() };
        }
        0
    }

    // =========================================================================
    // Subclassed WndProc (Runs on the target window's UI thread)
    // =========================================================================

    /// # Safety
    /// Must run on the UI thread owning `hwnd` with a valid original `WndProc` pointer `orig`.
    unsafe fn dispatch_synth_raw_mouse(
        orig: isize,
        hwnd: HWND,
        button_flags: WORD,
        button_data: WORD,
        dx: LONG,
        dy: LONG,
    ) {
        // SAFETY: `IsWindow` safely validates any arbitrary `HWND` value.
        if unsafe { IsWindow(hwnd) } == 0 {
            return;
        }
        let pkt = RAWINPUT {
            header: RAWINPUTHEADER {
                dw_type: RIM_TYPEMOUSE,
                dw_size: (size_of::<RAWINPUTHEADER>() + size_of::<RAWMOUSE>()) as DWORD,
                h_device: MOUSE_RAW_DEVICE.load(Ordering::Relaxed),
                w_param: RIM_INPUT,
            },
            data: RAWINPUT_DATA {
                mouse: RAWMOUSE {
                    us_flags: 0, // MOUSE_MOVE_RELATIVE
                    _pad: 0,
                    us_button_flags: button_flags,
                    us_button_data: button_data,
                    ul_raw_buttons: 0,
                    l_last_x: dx,
                    l_last_y: dy,
                    ul_extra_information: 0,
                },
            },
        };
        enqueue_raw_buffer_pkt(pkt);
        if let Some((handle, _slot_guard)) = push_synth_rawinput(pkt) {
            // SAFETY: Invoking original WndProc on UI thread while `_slot_guard` keeps the TLS
            // packet alive for synchronous `GetRawInputData(handle, ...)`.
            unsafe {
                CallWindowProcW(orig, hwnd, WM_INPUT, RIM_INPUT, handle);
            }
        }
    }

    /// # Safety
    /// Must run on the UI thread owning `hwnd` with a valid original `WndProc` pointer `orig`.
    unsafe fn dispatch_synth_raw_key(
        orig: isize,
        hwnd: HWND,
        vk: u32,
        scan_hint: i32,
        ext: bool,
        is_up: bool,
        is_syskey: bool,
    ) {
        // SAFETY: `IsWindow` safely validates any arbitrary `HWND` value.
        if unsafe { IsWindow(hwnd) } == 0 {
            return;
        }
        let scan = if scan_hint > 0 {
            (scan_hint as u32) & 0xFF
        } else {
            // SAFETY: Pure Win32 VK-to-scancode lookup.
            (unsafe { MapVirtualKeyW(vk, MAPVK_VK_TO_VSC) }) & 0xFF
        };
        let mut flags = if is_up { RI_KEY_BREAK } else { RI_KEY_MAKE };
        if ext || is_extended_vk(vk) {
            flags |= RI_KEY_E0;
        }
        let message = match (is_syskey, is_up) {
            (true, true) => WM_SYSKEYUP,
            (true, false) => WM_SYSKEYDOWN,
            (false, true) => WM_KEYUP,
            (false, false) => WM_KEYDOWN,
        };
        let pkt = RAWINPUT {
            header: RAWINPUTHEADER {
                dw_type: RIM_TYPEKEYBOARD,
                dw_size: (size_of::<RAWINPUTHEADER>() + size_of::<RAWKEYBOARD>()) as DWORD,
                h_device: KEYBOARD_RAW_DEVICE.load(Ordering::Relaxed),
                w_param: RIM_INPUT,
            },
            data: RAWINPUT_DATA {
                keyboard: RAWKEYBOARD {
                    make_code: scan as WORD,
                    flags,
                    reserved: 0,
                    vkey: vk as WORD,
                    message,
                    extra_information: 0,
                },
            },
        };
        enqueue_raw_buffer_pkt(pkt);
        if let Some((handle, _slot_guard)) = push_synth_rawinput(pkt) {
            // SAFETY: Invoking original WndProc synchronously while `_slot_guard` owns the slot.
            unsafe {
                CallWindowProcW(orig, hwnd, WM_INPUT, RIM_INPUT, handle);
            }
        }
    }

    /// Clamps a candidate screen-space virtual cursor position to the active `ClipCursor` rect
    /// (if set) or otherwise to the target window's screen-space client area so relative mouse
    /// deltas cannot drift the virtual cursor infinitely off-window.
    fn clamp_virtual_cursor_screen(
        shm: &SharedVirtInputState,
        hwnd: HWND,
        x: i32,
        y: i32,
    ) -> (i32, i32) {
        if shm.clip_rect_active.load(Ordering::Acquire) == 1 {
            let left = shm.clip_rect_left.load(Ordering::Acquire);
            let top = shm.clip_rect_top.load(Ordering::Acquire);
            let right = shm.clip_rect_right.load(Ordering::Acquire);
            let bottom = shm.clip_rect_bottom.load(Ordering::Acquire);
            if right > left && bottom > top {
                return (x.clamp(left, right - 1), y.clamp(top, bottom - 1));
            }
        }
        if hwnd != 0 {
            let mut rc = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            // SAFETY: Valid stack `RECT` and `POINT` structs.
            if unsafe { GetClientRect(hwnd, &mut rc) } != 0 {
                let mut tl = POINT {
                    x: rc.left,
                    y: rc.top,
                };
                let mut br = POINT {
                    x: rc.right,
                    y: rc.bottom,
                };
                // SAFETY: Converting client bounds to screen space inside target DPI context.
                if unsafe {
                    ClientToScreen(hwnd, &mut tl) != 0 && ClientToScreen(hwnd, &mut br) != 0
                } && br.x > tl.x
                    && br.y > tl.y
                {
                    return (x.clamp(tl.x, br.x - 1), y.clamp(tl.y, br.y - 1));
                }
            }
        }
        (x, y)
    }

    /// Returns `true` when `EVT_RETARGET_HWND` switched the target window to a different `HWND`
    /// and the caller must stop draining further events in this window's batch.
    ///
    /// # Safety
    /// Must run on the UI thread owning `hwnd` with a valid original `WndProc` pointer `orig`.
    unsafe fn dispatch_single_event_on_ui_thread(
        orig: isize,
        hwnd: HWND,
        shm: &SharedVirtInputState,
        evt: VirtInputEvent,
    ) -> bool {
        if evt.kind != EVT_ACTIVATE_WINDOW
            && evt.kind != EVT_RELEASE_ALL
            && evt.kind != EVT_RETARGET_HWND
            && !LATE_ACTIVATE_SENT.swap(true, Ordering::AcqRel)
        {
            // SAFETY: Sending synthetic focus activation to original WndProc on UI thread.
            unsafe {
                CallWindowProcW(orig, hwnd, WM_ACTIVATEAPP, 1, 0);
                CallWindowProcW(orig, hwnd, WM_NCACTIVATE, 1, 0);
                CallWindowProcW(orig, hwnd, WM_ACTIVATE, WA_ACTIVE, 0);
                CallWindowProcW(orig, hwnd, WM_SETFOCUS, 0, 0);
            }
            // SAFETY: `IsWindow` safely validates any arbitrary `HWND` value.
            if unsafe { IsWindow(hwnd) } == 0 {
                return true;
            }
        }

        match evt.kind {
            EVT_ACTIVATE_WINDOW => {
                // SAFETY: Calling original WndProc synchronously on UI thread.
                unsafe {
                    CallWindowProcW(orig, hwnd, WM_ACTIVATEAPP, 1, 0);
                    CallWindowProcW(orig, hwnd, WM_NCACTIVATE, 1, 0);
                    CallWindowProcW(orig, hwnd, WM_ACTIVATE, WA_ACTIVE, 0);
                    CallWindowProcW(orig, hwnd, WM_SETFOCUS, 0, 0);
                }
            }
            EVT_MOUSE_MOVE => {
                let (sx, sy, cx, cy) = resolve_mouse_coords(hwnd, evt.flags, evt.arg0, evt.arg1);
                let prev_x = shm.cursor_screen_x.swap(sx, Ordering::AcqRel);
                let prev_y = shm.cursor_screen_y.swap(sy, Ordering::AcqRel);
                let mask = evt.arg2 as usize;
                if (mask & MK_LBUTTON) != 0
                    && (shm.key_states[VK_LBUTTON].load(Ordering::Acquire) & 0x80) == 0
                {
                    shm.set_key_down(VK_LBUTTON, true);
                }
                if (mask & MK_RBUTTON) != 0
                    && (shm.key_states[VK_RBUTTON].load(Ordering::Acquire) & 0x80) == 0
                {
                    shm.set_key_down(VK_RBUTTON, true);
                }
                if (mask & MK_MBUTTON) != 0
                    && (shm.key_states[VK_MBUTTON].load(Ordering::Acquire) & 0x80) == 0
                {
                    shm.set_key_down(VK_MBUTTON, true);
                }
                if (mask & MK_XBUTTON1) != 0
                    && (shm.key_states[VK_XBUTTON1].load(Ordering::Acquire) & 0x80) == 0
                {
                    shm.set_key_down(VK_XBUTTON1, true);
                }
                if (mask & MK_XBUTTON2) != 0
                    && (shm.key_states[VK_XBUTTON2].load(Ordering::Acquire) & 0x80) == 0
                {
                    shm.set_key_down(VK_XBUTTON2, true);
                }
                let wp = mouse_wparam_from_shm(shm) | (mask & 0x7F);
                let (dest_hwnd, dest_cx, dest_cy) = if route_child_windows_enabled(shm) {
                    resolve_deepest_child(hwnd, cx, cy)
                } else {
                    (hwnd, cx, cy)
                };
                // SAFETY: Calling target WndProc / child `SendMessageW` synchronously on UI thread.
                unsafe {
                    if dest_hwnd != hwnd {
                        SendMessageW(
                            dest_hwnd,
                            WM_SETCURSOR,
                            dest_hwnd as WPARAM,
                            (HTCLIENT | ((WM_MOUSEMOVE as usize) << 16)) as LPARAM,
                        );
                        SendMessageW(dest_hwnd, WM_MOUSEMOVE, wp, make_lparam(dest_cx, dest_cy));
                    } else {
                        CallWindowProcW(
                            orig,
                            hwnd,
                            WM_SETCURSOR,
                            hwnd as WPARAM,
                            (HTCLIENT | ((WM_MOUSEMOVE as usize) << 16)) as LPARAM,
                        );
                        CallWindowProcW(orig, hwnd, WM_MOUSEMOVE, wp, make_lparam(cx, cy));
                    }
                    let dx = sx.saturating_sub(prev_x).clamp(-2000, 2000);
                    let dy = sy.saturating_sub(prev_y).clamp(-2000, 2000);
                    if dx != 0 || dy != 0 {
                        crate::dinput_hook::win_dinput::record_mouse_delta(dx, dy, 0);
                        dispatch_synth_raw_mouse(orig, hwnd, 0, 0, dx, dy);
                    }
                }
            }
            EVT_MOUSE_DOWN => {
                let (sx, sy, cx, cy) = resolve_mouse_coords(hwnd, evt.flags, evt.arg0, evt.arg1);
                shm.cursor_screen_x.store(sx, Ordering::Release);
                shm.cursor_screen_y.store(sy, Ordering::Release);
                let (vk, msg, hi_wp, ri_flag) = match evt.arg2 {
                    BTN_RIGHT => (VK_RBUTTON, WM_RBUTTONDOWN, 0, RI_MOUSE_RIGHT_BUTTON_DOWN),
                    BTN_MIDDLE => (VK_MBUTTON, WM_MBUTTONDOWN, 0, RI_MOUSE_MIDDLE_BUTTON_DOWN),
                    BTN_X1 => (
                        VK_XBUTTON1,
                        WM_XBUTTONDOWN,
                        XBUTTON1 << 16,
                        RI_MOUSE_BUTTON_4_DOWN,
                    ),
                    BTN_X2 => (
                        VK_XBUTTON2,
                        WM_XBUTTONDOWN,
                        XBUTTON2 << 16,
                        RI_MOUSE_BUTTON_5_DOWN,
                    ),
                    _ => (VK_LBUTTON, WM_LBUTTONDOWN, 0, RI_MOUSE_LEFT_BUTTON_DOWN),
                };
                shm.set_key_down(vk, true);
                crate::dinput_hook::win_dinput::record_mouse_button(evt.arg2, true);
                let wp = mouse_wparam_from_shm(shm) | hi_wp;
                let (dest_hwnd, dest_cx, dest_cy) = if route_child_windows_enabled(shm) {
                    resolve_deepest_child(hwnd, cx, cy)
                } else {
                    (hwnd, cx, cy)
                };
                let prev_focus = VIRTUAL_FOCUS_HWND.swap(dest_hwnd, Ordering::AcqRel);
                // SAFETY: Calling original WndProc or child `SendMessageW` synchronously on UI thread.
                unsafe {
                    if dest_hwnd != hwnd {
                        if prev_focus != dest_hwnd {
                            SendMessageW(dest_hwnd, WM_SETFOCUS, prev_focus as WPARAM, 0);
                        }
                        SendMessageW(
                            dest_hwnd,
                            WM_MOUSEACTIVATE,
                            hwnd as WPARAM,
                            (HTCLIENT | ((msg as usize) << 16)) as LPARAM,
                        );
                        SendMessageW(dest_hwnd, msg, wp, make_lparam(dest_cx, dest_cy));
                    } else {
                        CallWindowProcW(
                            orig,
                            hwnd,
                            WM_MOUSEACTIVATE,
                            hwnd as WPARAM,
                            (HTCLIENT | ((msg as usize) << 16)) as LPARAM,
                        );
                        CallWindowProcW(orig, hwnd, msg, wp, make_lparam(cx, cy));
                    }
                    dispatch_synth_raw_mouse(orig, hwnd, ri_flag, 0, 0, 0);
                }
            }
            EVT_MOUSE_UP => {
                let (sx, sy, cx, cy) = resolve_mouse_coords(hwnd, evt.flags, evt.arg0, evt.arg1);
                shm.cursor_screen_x.store(sx, Ordering::Release);
                shm.cursor_screen_y.store(sy, Ordering::Release);
                let (vk, msg, hi_wp, ri_flag) = match evt.arg2 {
                    BTN_RIGHT => (VK_RBUTTON, WM_RBUTTONUP, 0, RI_MOUSE_RIGHT_BUTTON_UP),
                    BTN_MIDDLE => (VK_MBUTTON, WM_MBUTTONUP, 0, RI_MOUSE_MIDDLE_BUTTON_UP),
                    BTN_X1 => (
                        VK_XBUTTON1,
                        WM_XBUTTONUP,
                        XBUTTON1 << 16,
                        RI_MOUSE_BUTTON_4_UP,
                    ),
                    BTN_X2 => (
                        VK_XBUTTON2,
                        WM_XBUTTONUP,
                        XBUTTON2 << 16,
                        RI_MOUSE_BUTTON_5_UP,
                    ),
                    _ => (VK_LBUTTON, WM_LBUTTONUP, 0, RI_MOUSE_LEFT_BUTTON_UP),
                };
                shm.set_key_down(vk, false);
                crate::dinput_hook::win_dinput::record_mouse_button(evt.arg2, false);
                let wp = mouse_wparam_from_shm(shm) | hi_wp;
                let (dest_hwnd, dest_cx, dest_cy) = if route_child_windows_enabled(shm) {
                    resolve_deepest_child(hwnd, cx, cy)
                } else {
                    (hwnd, cx, cy)
                };
                // SAFETY: Calling original WndProc or child `SendMessageW` synchronously on UI thread.
                unsafe {
                    if dest_hwnd != hwnd {
                        SendMessageW(dest_hwnd, msg, wp, make_lparam(dest_cx, dest_cy));
                    } else {
                        CallWindowProcW(orig, hwnd, msg, wp, make_lparam(cx, cy));
                    }
                    dispatch_synth_raw_mouse(orig, hwnd, ri_flag, 0, 0, 0);
                }
            }
            EVT_MOUSE_DBLCLK => {
                let (sx, sy, cx, cy) = resolve_mouse_coords(hwnd, evt.flags, evt.arg0, evt.arg1);
                shm.cursor_screen_x.store(sx, Ordering::Release);
                shm.cursor_screen_y.store(sy, Ordering::Release);
                let (vk, msg, hi_wp, ri_flag) = match evt.arg2 {
                    BTN_RIGHT => (VK_RBUTTON, WM_RBUTTONDBLCLK, 0, RI_MOUSE_RIGHT_BUTTON_DOWN),
                    BTN_MIDDLE => (VK_MBUTTON, WM_MBUTTONDBLCLK, 0, RI_MOUSE_MIDDLE_BUTTON_DOWN),
                    BTN_X1 => (
                        VK_XBUTTON1,
                        WM_XBUTTONDBLCLK,
                        XBUTTON1 << 16,
                        RI_MOUSE_BUTTON_4_DOWN,
                    ),
                    BTN_X2 => (
                        VK_XBUTTON2,
                        WM_XBUTTONDBLCLK,
                        XBUTTON2 << 16,
                        RI_MOUSE_BUTTON_5_DOWN,
                    ),
                    _ => (VK_LBUTTON, WM_LBUTTONDBLCLK, 0, RI_MOUSE_LEFT_BUTTON_DOWN),
                };
                shm.set_key_down(vk, true);
                crate::dinput_hook::win_dinput::record_mouse_button(evt.arg2, true);
                let wp = mouse_wparam_from_shm(shm) | hi_wp;
                let (dest_hwnd, dest_cx, dest_cy) = if route_child_windows_enabled(shm) {
                    resolve_deepest_child(hwnd, cx, cy)
                } else {
                    (hwnd, cx, cy)
                };
                VIRTUAL_FOCUS_HWND.store(dest_hwnd, Ordering::Release);
                // SAFETY: Calling original WndProc or child `SendMessageW` synchronously on UI thread.
                unsafe {
                    if dest_hwnd != hwnd {
                        SendMessageW(dest_hwnd, msg, wp, make_lparam(dest_cx, dest_cy));
                    } else {
                        CallWindowProcW(orig, hwnd, msg, wp, make_lparam(cx, cy));
                    }
                    dispatch_synth_raw_mouse(orig, hwnd, ri_flag, 0, 0, 0);
                }
            }
            EVT_MOUSE_WHEEL | EVT_MOUSE_HWHEEL => {
                let is_hwheel = evt.kind == EVT_MOUSE_HWHEEL;
                let (sx, sy, cx, cy) = if (evt.flags & EVT_FLAG_USE_LIVE_CURSOR) != 0 {
                    let lx = shm.cursor_screen_x.load(Ordering::Acquire);
                    let ly = shm.cursor_screen_y.load(Ordering::Acquire);
                    let mut pt = POINT { x: lx, y: ly };
                    // SAFETY: `pt` is a valid stack `POINT`.
                    unsafe { ScreenToClient(hwnd, &mut pt) };
                    (lx, ly, pt.x, pt.y)
                } else {
                    let (sx, sy, cx, cy) =
                        resolve_mouse_coords(hwnd, evt.flags, evt.arg0, evt.arg1);
                    shm.cursor_screen_x.store(sx, Ordering::Release);
                    shm.cursor_screen_y.store(sy, Ordering::Release);
                    (sx, sy, cx, cy)
                };
                let delta = evt.arg2.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                let wp = mouse_wparam_from_shm(shm) | (((delta as u16) as usize) << 16);
                let lp = make_lparam(sx, sy);
                if !is_hwheel {
                    crate::dinput_hook::win_dinput::record_mouse_delta(0, 0, delta as i32);
                }
                let (dest_hwnd, _, _) = if route_child_windows_enabled(shm) {
                    resolve_deepest_child(hwnd, cx, cy)
                } else {
                    (hwnd, cx, cy)
                };
                let msg = if is_hwheel {
                    WM_MOUSEHWHEEL
                } else {
                    WM_MOUSEWHEEL
                };
                let ri_flag = if is_hwheel {
                    RI_MOUSE_HWHEEL
                } else {
                    RI_MOUSE_WHEEL
                };
                // SAFETY: Calling original WndProc or child `SendMessageW` synchronously on UI
                // thread (`WM_MOUSEWHEEL`/`WM_MOUSEHWHEEL` always carry screen coords in `lParam`).
                unsafe {
                    if dest_hwnd != hwnd {
                        SendMessageW(dest_hwnd, msg, wp, lp);
                    } else {
                        CallWindowProcW(orig, hwnd, msg, wp, lp);
                    }
                    dispatch_synth_raw_mouse(orig, hwnd, ri_flag, delta as WORD, 0, 0);
                }
            }
            EVT_KEY_DOWN => {
                let vk = evt.arg0 as u32;
                if (vk as usize) < 256 {
                    shm.set_key_down(vk as usize, true);
                    let (wm_vk, scan, force_ext) = canonical_modifier_wm_vk_and_scan(vk, evt.arg1);
                    let ext = evt.arg2 != 0 || force_ext;
                    crate::dinput_hook::win_dinput::record_key_event(vk, scan, ext, true);
                    let is_syskey = (evt.flags & EVT_FLAG_SYSKEY) != 0;
                    let msg = if is_syskey { WM_SYSKEYDOWN } else { WM_KEYDOWN };
                    let lp = build_key_lparam(wm_vk, scan, ext, false, is_syskey);
                    let child_focus = active_child_focus_hwnd(shm, hwnd);
                    // SAFETY: Calling original WndProc or focused child synchronously on UI thread.
                    unsafe {
                        if let Some(child) = child_focus {
                            SendMessageW(child, msg, wm_vk as WPARAM, lp);
                        } else {
                            CallWindowProcW(orig, hwnd, msg, wm_vk as WPARAM, lp);
                        }
                        dispatch_synth_raw_key(orig, hwnd, wm_vk, scan, ext, false, is_syskey);
                    }
                }
            }
            EVT_KEY_UP => {
                let vk = evt.arg0 as u32;
                if (vk as usize) < 256 {
                    shm.set_key_down(vk as usize, false);
                    let (wm_vk, scan, force_ext) = canonical_modifier_wm_vk_and_scan(vk, evt.arg1);
                    let ext = evt.arg2 != 0 || force_ext;
                    crate::dinput_hook::win_dinput::record_key_event(vk, scan, ext, false);
                    let is_syskey = (evt.flags & EVT_FLAG_SYSKEY) != 0;
                    let msg = if is_syskey { WM_SYSKEYUP } else { WM_KEYUP };
                    let lp = build_key_lparam(wm_vk, scan, ext, true, is_syskey);
                    let child_focus = active_child_focus_hwnd(shm, hwnd);
                    // SAFETY: Calling original WndProc or focused child synchronously on UI thread.
                    unsafe {
                        if let Some(child) = child_focus {
                            SendMessageW(child, msg, wm_vk as WPARAM, lp);
                        } else {
                            CallWindowProcW(orig, hwnd, msg, wm_vk as WPARAM, lp);
                        }
                        dispatch_synth_raw_key(orig, hwnd, wm_vk, scan, ext, true, is_syskey);
                    }
                }
            }
            EVT_CHAR => {
                let repeat = (evt.arg1.max(1) as u32) & 0xFFFF;
                let wp = ((evt.arg0 as u32) & 0xFFFF) as WPARAM;
                let child_focus = active_child_focus_hwnd(shm, hwnd);
                // SAFETY: Calling original WndProc or focused child synchronously on UI thread.
                unsafe {
                    if let Some(child) = child_focus {
                        SendMessageW(child, WM_CHAR, wp, repeat as LPARAM);
                    } else {
                        CallWindowProcW(orig, hwnd, WM_CHAR, wp, repeat as LPARAM);
                    }
                }
            }
            EVT_RAW_MOUSE_DELTA => {
                let dx = evt.arg0;
                let dy = evt.arg1;
                crate::dinput_hook::win_dinput::record_mouse_delta(dx, dy, 0);
                let prev_x = shm.cursor_screen_x.load(Ordering::Acquire);
                let prev_y = shm.cursor_screen_y.load(Ordering::Acquire);
                let (nx, ny) = clamp_virtual_cursor_screen(
                    shm,
                    hwnd,
                    prev_x.saturating_add(dx),
                    prev_y.saturating_add(dy),
                );
                shm.cursor_screen_x.store(nx, Ordering::Release);
                shm.cursor_screen_y.store(ny, Ordering::Release);
                // SAFETY: Calling original WndProc synchronously on UI thread; raw delta `(dx, dy)`
                // stays unclamped for 3D cameras while virtual cursor stays clamped to clip/client rect.
                unsafe {
                    dispatch_synth_raw_mouse(orig, hwnd, 0, 0, dx, dy);
                    if IsWindow(hwnd) != 0 {
                        let mut pt = POINT { x: nx, y: ny };
                        ScreenToClient(hwnd, &mut pt);
                        let wp = mouse_wparam_from_shm(shm);
                        CallWindowProcW(orig, hwnd, WM_MOUSEMOVE, wp, make_lparam(pt.x, pt.y));
                    }
                }
            }
            EVT_RELEASE_ALL => {
                crate::dinput_hook::win_dinput::reset_pending_state();
                clear_raw_buffer_queue();
                let mut pt = POINT {
                    x: shm.cursor_screen_x.load(Ordering::Acquire),
                    y: shm.cursor_screen_y.load(Ordering::Acquire),
                };
                // SAFETY: Valid stack `POINT`.
                unsafe { ScreenToClient(hwnd, &mut pt) };
                let (mouse_dest, mouse_cx, mouse_cy) = if route_child_windows_enabled(shm) {
                    resolve_deepest_child(hwnd, pt.x, pt.y)
                } else {
                    (hwnd, pt.x, pt.y)
                };
                let lp_mouse = make_lparam(mouse_cx, mouse_cy);
                let child_focus = active_child_focus_hwnd(shm, hwnd);
                let has_lr_shift = ((shm.key_states[VK_LSHIFT].load(Ordering::Acquire)
                    | shm.key_states[VK_RSHIFT].load(Ordering::Acquire))
                    & 0x80)
                    != 0;
                let has_lr_ctrl = ((shm.key_states[VK_LCONTROL].load(Ordering::Acquire)
                    | shm.key_states[VK_RCONTROL].load(Ordering::Acquire))
                    & 0x80)
                    != 0;
                let has_lr_menu = ((shm.key_states[VK_LMENU].load(Ordering::Acquire)
                    | shm.key_states[VK_RMENU].load(Ordering::Acquire))
                    & 0x80)
                    != 0;

                for (vk, slot) in shm.key_states.iter().enumerate() {
                    // SAFETY: `IsWindow` safely validates any arbitrary `HWND` value.
                    if unsafe { IsWindow(hwnd) } == 0 {
                        break;
                    }
                    if (slot.load(Ordering::Acquire) & 0x80) == 0 {
                        continue;
                    }
                    slot.store(0, Ordering::Release);
                    // Avoid emitting duplicate generic modifier WM_KEYUP when L/R is also set.
                    if (vk == VK_SHIFT && has_lr_shift)
                        || (vk == VK_CONTROL && has_lr_ctrl)
                        || (vk == VK_MENU && has_lr_menu)
                    {
                        continue;
                    }
                    // SAFETY: Calling original WndProc or child `SendMessageW` synchronously on UI thread.
                    unsafe {
                        match vk {
                            VK_LBUTTON | VK_RBUTTON | VK_MBUTTON | VK_XBUTTON1 | VK_XBUTTON2 => {
                                let (btn, msg, wp, ri_flag) = match vk {
                                    VK_RBUTTON => {
                                        (BTN_RIGHT, WM_RBUTTONUP, 0usize, RI_MOUSE_RIGHT_BUTTON_UP)
                                    }
                                    VK_MBUTTON => (
                                        BTN_MIDDLE,
                                        WM_MBUTTONUP,
                                        0usize,
                                        RI_MOUSE_MIDDLE_BUTTON_UP,
                                    ),
                                    VK_XBUTTON1 => {
                                        (BTN_X1, WM_XBUTTONUP, XBUTTON1 << 16, RI_MOUSE_BUTTON_4_UP)
                                    }
                                    VK_XBUTTON2 => {
                                        (BTN_X2, WM_XBUTTONUP, XBUTTON2 << 16, RI_MOUSE_BUTTON_5_UP)
                                    }
                                    _ => (BTN_LEFT, WM_LBUTTONUP, 0usize, RI_MOUSE_LEFT_BUTTON_UP),
                                };
                                crate::dinput_hook::win_dinput::record_mouse_button(btn, false);
                                if mouse_dest != hwnd {
                                    SendMessageW(mouse_dest, msg, wp, lp_mouse);
                                } else {
                                    CallWindowProcW(orig, hwnd, msg, wp, lp_mouse);
                                }
                                dispatch_synth_raw_mouse(orig, hwnd, ri_flag, 0, 0, 0);
                            }
                            _ => {
                                let (wm_vk, scan, force_ext) =
                                    canonical_modifier_wm_vk_and_scan(vk as u32, 0);
                                crate::dinput_hook::win_dinput::record_key_event(
                                    vk as u32, scan, force_ext, false,
                                );
                                let lp = build_key_lparam(wm_vk, scan, force_ext, true, false);
                                if let Some(child) = child_focus {
                                    SendMessageW(child, WM_KEYUP, wm_vk as WPARAM, lp);
                                } else {
                                    CallWindowProcW(orig, hwnd, WM_KEYUP, wm_vk as WPARAM, lp);
                                }
                                dispatch_synth_raw_key(
                                    orig, hwnd, wm_vk, scan, force_ext, true, false,
                                );
                            }
                        }
                    }
                }
                shm.clear_all_keys();
                shm.reset_all_gamepads_neutral();
                VIRTUAL_CAPTURE_HWND.store(0, Ordering::Release);
                VIRTUAL_FOCUS_HWND.store(0, Ordering::Release);
            }
            EVT_RETARGET_HWND => {
                let lo = evt.arg0 as u32 as u64;
                let hi = evt.arg1 as u32 as u64;
                let next_hwnd = lo | (hi << 32);
                if next_hwnd != 0 {
                    let next_native = u64_to_hwnd(next_hwnd);
                    // SAFETY: `IsWindow` safely validates arbitrary `HWND` values.
                    if unsafe { IsWindow(next_native) } != 0 {
                        shm.target_hwnd.store(next_hwnd, Ordering::Release);
                        VIRTUAL_FOCUS_HWND.store(0, Ordering::Release);
                        LATE_ACTIVATE_SENT.store(false, Ordering::Release);
                        if next_native != hwnd {
                            ensure_wndproc_subclassed(shm, next_native);
                            if shm.has_pending_events() {
                                // SAFETY: `next_native` validated by `IsWindow`; posting wake msg.
                                unsafe { PostMessageW(next_native, WM_VIRT_INPUT_DISPATCH, 0, 0) };
                            }
                            shm.injected_events_count.fetch_add(1, Ordering::Relaxed);
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
        shm.injected_events_count.fetch_add(1, Ordering::Relaxed);
        false
    }

    unsafe extern "system" fn hook_wndproc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let orig = lookup_orig_wndproc(hwnd);
        if orig == 0 {
            // SAFETY: Fallback to standard Win32 default window procedure.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }

        if msg == WM_NCDESTROY {
            {
                let _guard = subclass_lock()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                safe_unsubclass_window_locked(hwnd);
                remove_orig_wndproc(hwnd);
                if SUBCLASSED_HWND.load(Ordering::Acquire) == hwnd {
                    SUBCLASSED_HWND.store(0, Ordering::Release);
                    VIRTUAL_FOCUS_HWND.store(0, Ordering::Release);
                    if let Some(shm) = acquire_shm_guard(false) {
                        shm.wndproc_subclassed.store(0, Ordering::Release);
                    }
                }
            }
            // SAFETY: Forwarding `WM_NCDESTROY` to original WndProc (never under `SUBCLASS_LOCK`).
            return unsafe { CallWindowProcW(orig, hwnd, msg, wparam, lparam) };
        }

        if msg == WM_VIRT_INPUT_ACTIVATE {
            // SAFETY: Sending synthetic activation on UI thread.
            unsafe {
                CallWindowProcW(orig, hwnd, WM_ACTIVATEAPP, 1, 0);
                CallWindowProcW(orig, hwnd, WM_NCACTIVATE, 1, 0);
                CallWindowProcW(orig, hwnd, WM_ACTIVATE, WA_ACTIVE, 0);
                CallWindowProcW(orig, hwnd, WM_SETFOCUS, 0, 0);
            }
            return 0;
        }

        if msg == WM_VIRT_INPUT_DISPATCH {
            if let Some(shm) = acquire_shm_guard(false) {
                let target = u64_to_hwnd(shm.target_hwnd.load(Ordering::Acquire));
                if target != 0 && target != hwnd {
                    return 0;
                }
                // SAFETY: `IsWindow` safely validates any arbitrary `HWND` value.
                if unsafe { IsWindow(hwnd) } == 0 {
                    return 0;
                }
                let mut processed = 0usize;
                while processed < EVENT_RING_CAP {
                    let Some(evt) = shm.pop_event() else {
                        break;
                    };
                    // SAFETY: Executing on `hwnd`'s UI thread with valid `orig`.
                    let stop_batch =
                        unsafe { dispatch_single_event_on_ui_thread(orig, hwnd, &shm, evt) };
                    processed += 1;
                    // SAFETY: `IsWindow` safely validates any arbitrary `HWND` value.
                    if stop_batch || unsafe { IsWindow(hwnd) } == 0 {
                        break;
                    }
                }
            }
            return 0;
        }

        if let Some((_, target)) = active_target_hwnd()
            && target == hwnd
        {
            match msg {
                WM_ACTIVATE if (wparam & 0xFFFF) == WA_INACTIVE => return 0,
                WM_ACTIVATEAPP if wparam == 0 => return 0,
                WM_KILLFOCUS => return 0,
                WM_NCACTIVATE if wparam == 0 => return 1,
                WM_MOUSELEAVE | WM_NCMOUSELEAVE | WM_CAPTURECHANGED => return 0,
                WM_INPUT if synth_rawinput_slot_index(lparam).is_none() => return 0,
                _ => {}
            }
        }

        // SAFETY: Forwarding unhandled message to original WndProc.
        unsafe { CallWindowProcW(orig, hwnd, msg, wparam, lparam) }
    }

    // =========================================================================
    // Hook Installation & Background Watcher Thread
    // =========================================================================

    pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    fn install_hook_api(
        module: &str,
        proc_name: &str,
        detour: *mut c_void,
        slot: &AtomicPtr<c_void>,
        mask_bit: u32,
        mask_acc: &mut u32,
    ) {
        // SAFETY: `detour` has exact `extern "system"` signature matching `module!proc_name`.
        if let Ok(orig) = unsafe { MinHook::create_hook_api(module, proc_name, detour) } {
            slot.store(orig, Ordering::Release);
            *mask_acc |= mask_bit;
        }
    }

    fn install_all_hooks() -> u32 {
        let mut mask = 0u32;
        install_hook_api(
            "user32",
            "GetForegroundWindow",
            detour_get_foreground_window as *mut c_void,
            &ORIG_GET_FOREGROUND_WINDOW,
            HOOK_MASK_GET_FOREGROUND,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetActiveWindow",
            detour_get_active_window as *mut c_void,
            &ORIG_GET_ACTIVE_WINDOW,
            HOOK_MASK_GET_ACTIVE,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetFocus",
            detour_get_focus as *mut c_void,
            &ORIG_GET_FOCUS,
            HOOK_MASK_GET_FOCUS,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetCursorPos",
            detour_get_cursor_pos as *mut c_void,
            &ORIG_GET_CURSOR_POS,
            HOOK_MASK_GET_CURSOR_POS,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetPhysicalCursorPos",
            detour_get_phys_cursor_pos as *mut c_void,
            &ORIG_GET_PHYS_CURSOR_POS,
            HOOK_MASK_GET_PHYS_CURSOR_POS,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "SetCursorPos",
            detour_set_cursor_pos as *mut c_void,
            &ORIG_SET_CURSOR_POS,
            HOOK_MASK_SET_CURSOR_POS,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "ClipCursor",
            detour_clip_cursor as *mut c_void,
            &ORIG_CLIP_CURSOR,
            HOOK_MASK_CLIP_CURSOR,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetClipCursor",
            detour_get_clip_cursor as *mut c_void,
            &ORIG_GET_CLIP_CURSOR,
            HOOK_MASK_GET_CLIP_CURSOR,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetAsyncKeyState",
            detour_get_async_key_state as *mut c_void,
            &ORIG_GET_ASYNC_KEY_STATE,
            HOOK_MASK_GET_ASYNC_KEY_STATE,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetKeyState",
            detour_get_key_state as *mut c_void,
            &ORIG_GET_KEY_STATE,
            HOOK_MASK_GET_KEY_STATE,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetKeyboardState",
            detour_get_keyboard_state as *mut c_void,
            &ORIG_GET_KEYBOARD_STATE,
            HOOK_MASK_GET_KEYBOARD_STATE,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetRawInputData",
            detour_get_raw_input_data as *mut c_void,
            &ORIG_GET_RAW_INPUT_DATA,
            HOOK_MASK_GET_RAW_INPUT_DATA,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetRawInputBuffer",
            detour_get_raw_input_buffer as *mut c_void,
            &ORIG_GET_RAW_INPUT_BUFFER,
            HOOK_MASK_GET_RAW_INPUT_BUFFER,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "WindowFromPoint",
            detour_window_from_point as *mut c_void,
            &ORIG_WINDOW_FROM_POINT,
            HOOK_MASK_WINDOW_FROM_POINT,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "TrackMouseEvent",
            detour_track_mouse_event as *mut c_void,
            &ORIG_TRACK_MOUSE_EVENT,
            HOOK_MASK_TRACK_MOUSE_EVENT,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "SetCapture",
            detour_set_capture as *mut c_void,
            &ORIG_SET_CAPTURE,
            HOOK_MASK_SET_CAPTURE,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetCapture",
            detour_get_capture as *mut c_void,
            &ORIG_GET_CAPTURE,
            HOOK_MASK_GET_CAPTURE,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "ReleaseCapture",
            detour_release_capture as *mut c_void,
            &ORIG_RELEASE_CAPTURE,
            HOOK_MASK_RELEASE_CAPTURE,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "GetMessagePos",
            detour_get_message_pos as *mut c_void,
            &ORIG_GET_MESSAGE_POS,
            HOOK_MASK_GET_MESSAGE_POS,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "IsWindowVisible",
            detour_is_window_visible as *mut c_void,
            &ORIG_IS_WINDOW_VISIBLE,
            HOOK_MASK_IS_WINDOW_VISIBLE,
            &mut mask,
        );
        install_hook_api(
            "user32",
            "IsIconic",
            detour_is_iconic as *mut c_void,
            &ORIG_IS_ICONIC,
            HOOK_MASK_IS_ICONIC,
            &mut mask,
        );
        if mask != 0 {
            // SAFETY: All trampoline pointers were stored with `Release` before enabling detours.
            let _ = unsafe { MinHook::enable_all_hooks() };
        }
        mask
    }

    /// Caller must hold `subclass_lock()`.
    fn safe_unsubclass_window_locked(hwnd: HWND) {
        if hwnd == 0 {
            return;
        }
        let prev_orig = lookup_orig_wndproc(hwnd);
        if prev_orig == 0 {
            return;
        }
        let our_proc = hook_wndproc as *const () as isize;
        // SAFETY: `IsWindow` & `GetWindowLongPtrW` safely validate `hwnd`.
        let is_valid = unsafe { IsWindow(hwnd) != 0 };
        if !is_valid {
            remove_orig_wndproc(hwnd);
            return;
        }
        // SAFETY: `hwnd` was validated by `IsWindow`.
        let is_chain_head = unsafe { GetWindowLongPtrW(hwnd, GWLP_WNDPROC) == our_proc };
        if is_chain_head {
            // SAFETY: `hook_wndproc` is confirmed chain head; restore previous WndProc BEFORE
            // removing our table entry so concurrent UI-thread messages never see `orig == 0`.
            unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, prev_orig) };
            remove_orig_wndproc(hwnd);
        }
    }

    /// Restores `GWLP_WNDPROC` only if `hook_wndproc` is still the head of the subclass chain.
    /// If another overlay chained on top of us, leaves `(hwnd, prev_orig)` in `WNDPROC_MAP` so
    /// `hook_wndproc` keeps forwarding `hwnd`'s messages cleanly as a passthrough.
    fn safe_unsubclass_window(hwnd: HWND) {
        let _guard = subclass_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        safe_unsubclass_window_locked(hwnd);
    }

    fn ensure_wndproc_subclassed(shm: &SharedVirtInputState, hwnd: HWND) {
        let post_activate = {
            let _guard = subclass_lock()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // SAFETY: `IsWindow` safely validates any arbitrary `HWND` value.
            if hwnd == 0 || unsafe { IsWindow(hwnd) } == 0 {
                return;
            }
            let current = SUBCLASSED_HWND.load(Ordering::Acquire);
            if current == hwnd && lookup_orig_wndproc(hwnd) != 0 {
                shm.wndproc_subclassed.store(1, Ordering::Release);
                return;
            }
            if current != 0 && current != hwnd {
                safe_unsubclass_window_locked(current);
                SUBCLASSED_HWND.store(0, Ordering::Release);
                VIRTUAL_FOCUS_HWND.store(0, Ordering::Release);
                shm.wndproc_subclassed.store(0, Ordering::Release);
            }
            // Prune any stale entries whose windows were destroyed without delivering WM_NCDESTROY.
            {
                let mut map = WNDPROC_MAP
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                // SAFETY: `IsWindow` safely validates arbitrary `HWND` values.
                map.retain(|&(h, _)| unsafe { IsWindow(h) != 0 });
            }
            // If `hook_wndproc` is already in `hwnd`'s chain (e.g. an overlay sat on top of us when
            // we previously retargeted away), reuse that chain entry without double-subclassing!
            if lookup_orig_wndproc(hwnd) != 0 {
                SUBCLASSED_HWND.store(hwnd, Ordering::Release);
                shm.wndproc_subclassed.store(1, Ordering::Release);
                true
            } else {
                let our_proc = hook_wndproc as *const () as isize;
                // SAFETY: `hwnd` was validated by `IsWindow`; read current proc BEFORE installing
                // hook so `WNDPROC_MAP` is populated prior to any UI-thread entry into `hook_wndproc`.
                let cur_proc = unsafe { GetWindowLongPtrW(hwnd, GWLP_WNDPROC) };
                if cur_proc == 0 || cur_proc == our_proc {
                    false
                } else {
                    set_orig_wndproc(hwnd, cur_proc);
                    // SAFETY: `hook_wndproc` matches `WNDPROC` ABI; `hwnd` was validated by `IsWindow`.
                    let prev = unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, our_proc) };
                    if prev == 0 {
                        remove_orig_wndproc(hwnd);
                        false
                    } else {
                        if prev != cur_proc && prev != our_proc {
                            set_orig_wndproc(hwnd, prev);
                        }
                        SUBCLASSED_HWND.store(hwnd, Ordering::Release);
                        shm.wndproc_subclassed.store(1, Ordering::Release);
                        true
                    }
                }
            }
        };
        if post_activate {
            // SAFETY: Posting synthetic activation message to valid `hwnd` (outside `SUBCLASS_LOCK`).
            unsafe { PostMessageW(hwnd, WM_VIRT_INPUT_ACTIVATE, 0, 0) };
        }
    }

    fn discover_real_raw_input_devices() {
        let mut count: UINT = 0;
        let sz = size_of::<RAWINPUTDEVICELIST>() as UINT;
        // SAFETY: Querying device count with null buffer per `GetRawInputDeviceList` contract.
        if unsafe { GetRawInputDeviceList(null_mut(), &mut count, sz) } == u32::MAX || count == 0 {
            return;
        }
        let mut list = vec![
            RAWINPUTDEVICELIST {
                h_device: 0,
                dw_type: 0,
            };
            count as usize
        ];
        // SAFETY: `list` has capacity for `count` `RAWINPUTDEVICELIST` entries.
        let got = unsafe { GetRawInputDeviceList(list.as_mut_ptr(), &mut count, sz) };
        if got == u32::MAX {
            return;
        }
        let mut found_mouse = false;
        let mut found_kb = false;
        for dev in list.iter().take(got as usize) {
            if dev.h_device != 0 && dev.dw_type == RIM_TYPEMOUSE && !found_mouse {
                MOUSE_RAW_DEVICE.store(dev.h_device, Ordering::Relaxed);
                found_mouse = true;
            } else if dev.h_device != 0 && dev.dw_type == RIM_TYPEKEYBOARD && !found_kb {
                KEYBOARD_RAW_DEVICE.store(dev.h_device, Ordering::Relaxed);
                found_kb = true;
            }
        }
    }

    #[cfg(target_pointer_width = "64")]
    const DLL_ARCH_BITS: u32 = 64;
    #[cfg(target_pointer_width = "32")]
    const DLL_ARCH_BITS: u32 = 32;

    unsafe extern "system" fn worker_entry(_param: *mut c_void) -> DWORD {
        discover_real_raw_input_devices();
        // SAFETY: `GetCurrentProcessId` is always safe to call.
        let pid = unsafe { GetCurrentProcessId() };
        let prefix = std::env::var("VIRT_INPUT_IPC_PREFIX")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_IPC_PREFIX.to_string());
        let shm_w = to_wide_null(&shm_name_with_prefix(&prefix, pid));
        let evt_w = to_wide_null(&event_name_with_prefix(&prefix, pid));

        let mut h_map: HANDLE = 0;
        for _ in 0..40 {
            // SAFETY: `shm_w` is NUL-terminated UTF-16.
            h_map = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, shm_w.as_ptr()) };
            if h_map != 0 {
                break;
            }
            // SAFETY: Yielding briefly during startup race with host mapping creation.
            unsafe { Sleep(25) };
        }
        if h_map == 0 {
            return 1;
        }

        // SAFETY: `h_map` is a valid file mapping handle; size matches `SharedVirtInputState`.
        let view = unsafe {
            MapViewOfFile(
                h_map,
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                size_of::<SharedVirtInputState>(),
            )
        };
        if view.is_null() {
            // SAFETY: Closing handle on mapping failure.
            unsafe { CloseHandle(h_map) };
            return 2;
        }

        let shm_ptr = view as *mut SharedVirtInputState;
        SHM_CLOSING.store(false, Ordering::SeqCst);
        SHM_PTR.store(shm_ptr, Ordering::SeqCst);

        #[allow(unused_mut)]
        let mut mask = install_all_hooks();
        if crate::xinput_hook::win_xinput::scan_and_hook_loaded_xinput() {
            mask |= HOOK_MASK_XINPUT;
        }
        if crate::dinput_hook::win_dinput::scan_and_hook_loaded_dinput() {
            mask |= HOOK_MASK_DINPUT;
        }
        #[cfg(feature = "wasapi-audio-tap")]
        if crate::audio_tap::win_wasapi::ensure_audio_tap_attached(&prefix, pid, &STOP_REQUESTED) {
            mask |= HOOK_MASK_WASAPI_AUDIO_TAP;
        }

        // SAFETY: `shm_ptr` remains mapped for the entire duration of this loop until after
        // `SHM_CLOSING` + `IN_FLIGHT_DETOURS == 0` drain at function exit.
        let shm = unsafe { &*shm_ptr };
        shm.hooks_installed_mask.store(mask, Ordering::Release);
        shm.dll_arch_bits.store(DLL_ARCH_BITS, Ordering::Release);
        // SAFETY: `GetTickCount64` is always safe to call.
        shm.hook_heartbeat_ms
            .store(unsafe { GetTickCount64() }, Ordering::Release);
        shm.dll_attached.store(1, Ordering::Release);

        // SAFETY: `evt_w` is NUL-terminated UTF-16.
        let mut h_evt = unsafe { OpenEventW(SYNCHRONIZE, 0, evt_w.as_ptr()) };
        let mut was_active = false;
        let mut detach_handled = false;
        let mut last_synced_gen: u64 = 0;
        let mut last_ext_scan_ms: u64 = 0;

        while !STOP_REQUESTED.load(Ordering::Acquire) {
            // SAFETY: `GetTickCount64` is always safe to call.
            let now_ms = unsafe { GetTickCount64() };
            shm.hook_heartbeat_ms.store(now_ms, Ordering::Release);
            shm.dll_attached.store(1, Ordering::Release);
            shm.dll_arch_bits.store(DLL_ARCH_BITS, Ordering::Release);

            if h_evt == 0 {
                // SAFETY: `evt_w` is NUL-terminated UTF-16.
                h_evt = unsafe { OpenEventW(SYNCHRONIZE, 0, evt_w.as_ptr()) };
            }

            let valid = shm.is_valid();
            let detach_req = valid && shm.detach_requested.load(Ordering::Acquire) == 1;
            let is_active = valid && !detach_req && shm.active.load(Ordering::Acquire) == 1;
            let hwnd = if valid {
                u64_to_hwnd(shm.target_hwnd.load(Ordering::Acquire))
            } else {
                0
            };

            // Same-PID re-attach & initial generation handshake
            if valid {
                let hgen = shm.host_generation.load(Ordering::Acquire);
                if hgen != last_synced_gen {
                    detach_handled = false;
                    LATE_ACTIVATE_SENT.store(false, Ordering::Release);
                    clear_raw_buffer_queue();
                    VIRTUAL_CAPTURE_HWND.store(0, Ordering::Release);
                    VIRTUAL_FOCUS_HWND.store(0, Ordering::Release);
                    if is_active && hwnd != 0 {
                        ensure_wndproc_subclassed(shm, hwnd);
                    }
                    #[cfg(feature = "wasapi-audio-tap")]
                    if crate::audio_tap::win_wasapi::ensure_audio_tap_attached(
                        &prefix,
                        pid,
                        &STOP_REQUESTED,
                    ) {
                        mask |= HOOK_MASK_WASAPI_AUDIO_TAP;
                    }
                    shm.hooks_installed_mask.store(mask, Ordering::Release);
                    shm.dll_generation.store(hgen, Ordering::Release);
                    last_synced_gen = hgen;
                }
            }

            if is_active && hwnd != 0 {
                detach_handled = false;
                ensure_wndproc_subclassed(shm, hwnd);
                if now_ms.saturating_sub(last_ext_scan_ms) >= 300 {
                    last_ext_scan_ms = now_ms;
                    if crate::xinput_hook::win_xinput::scan_and_hook_loaded_xinput()
                        && (mask & HOOK_MASK_XINPUT) == 0
                    {
                        mask |= HOOK_MASK_XINPUT;
                        shm.hooks_installed_mask.store(mask, Ordering::Release);
                    }
                    if crate::dinput_hook::win_dinput::scan_and_hook_loaded_dinput()
                        && (mask & HOOK_MASK_DINPUT) == 0
                    {
                        mask |= HOOK_MASK_DINPUT;
                        shm.hooks_installed_mask.store(mask, Ordering::Release);
                    }
                }
                // SAFETY: `IsWindow` validates arbitrary `HWND`; `PostMessageW` posts custom wake msg.
                if shm.has_pending_events() && unsafe { IsWindow(hwnd) } != 0 {
                    unsafe { PostMessageW(hwnd, WM_VIRT_INPUT_DISPATCH, 0, 0) };
                }
                was_active = true;
            } else {
                // SAFETY: `IsWindow` validates arbitrary `HWND`.
                let hwnd_alive = hwnd != 0 && unsafe { IsWindow(hwnd) } != 0;
                if (was_active || detach_req) && !detach_handled {
                    detach_handled = true;
                    was_active = false;
                    crate::dinput_hook::win_dinput::reset_pending_state();
                    VIRTUAL_CAPTURE_HWND.store(0, Ordering::Release);
                    if valid && !hwnd_alive {
                        shm.clear_all_keys();
                    }
                }
                if hwnd_alive && shm.has_pending_events() {
                    // Always wake the UI thread to drain pending events (e.g. `EVT_RELEASE_ALL`
                    // enqueued right after `active = 0` or `detach_requested = 1`), even after
                    // `detach_handled` is already set.
                    // SAFETY: `hwnd` was validated by `IsWindow`; posting wake msg.
                    unsafe { PostMessageW(hwnd, WM_VIRT_INPUT_DISPATCH, 0, 0) };
                }
            }

            let wait_ms = if is_active { 10 } else { 50 };
            if h_evt != 0 {
                // SAFETY: `h_evt` is a valid Win32 event handle opened with `SYNCHRONIZE`.
                unsafe { WaitForSingleObject(h_evt, wait_ms) };
            } else {
                // SAFETY: Idle sleep when event handle is unavailable.
                unsafe { Sleep(wait_ms) };
            }
        }

        // Clean shutdown with in-flight detour drain before unmapping SHM (prevents UAF).
        #[cfg(feature = "wasapi-audio-tap")]
        crate::audio_tap::win_wasapi::shutdown_and_unmap();

        let sub_hwnd = SUBCLASSED_HWND.swap(0, Ordering::AcqRel);
        if sub_hwnd != 0 {
            safe_unsubclass_window(sub_hwnd);
        }
        VIRTUAL_FOCUS_HWND.store(0, Ordering::Release);
        shm.clear_all_keys();
        shm.wndproc_subclassed.store(0, Ordering::Release);
        shm.dll_attached.store(0, Ordering::Release);

        SHM_CLOSING.store(true, Ordering::SeqCst);
        SHM_PTR.store(null_mut(), Ordering::SeqCst);

        let mut drained = false;
        for _ in 0..100 {
            if IN_FLIGHT_DETOURS.load(Ordering::SeqCst) == 0 {
                drained = true;
                break;
            }
            // SAFETY: Waiting for in-flight detours to finish before unmapping SHM.
            unsafe { Sleep(5) };
        }

        if h_evt != 0 {
            // SAFETY: Closing owned event handle.
            unsafe { CloseHandle(h_evt) };
        }
        if drained {
            // SAFETY: `SHM_PTR` is null and `IN_FLIGHT_DETOURS == 0`, guaranteeing zero readers.
            unsafe {
                UnmapViewOfFile(view);
                CloseHandle(h_map);
            }
        }
        0
    }

    #[cfg(not(test))]
    #[unsafe(no_mangle)]
    pub extern "system" fn DllMain(
        h_inst: HMODULE,
        fdw_reason: DWORD,
        _lpv_reserved: *mut c_void,
    ) -> BOOL {
        match fdw_reason {
            DLL_PROCESS_ATTACH => {
                let mut pinned: HMODULE = 0;
                // SAFETY: Pinning this DLL via `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | PIN`
                // prevents external `FreeLibrary` from unmapping live MinHook detours;
                // `DisableThreadLibraryCalls` and spawning `worker_entry` are standard minimal
                // operations permitted inside `DllMain(DLL_PROCESS_ATTACH)`.
                unsafe {
                    GetModuleHandleExW(
                        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                        DllMain as *const () as *const u16,
                        &mut pinned,
                    );
                    DisableThreadLibraryCalls(h_inst);
                    let th = CreateThread(null(), 0, worker_entry, null_mut(), 0, null_mut());
                    if th != 0 {
                        CloseHandle(th);
                    }
                }
                1
            }
            DLL_PROCESS_DETACH => {
                STOP_REQUESTED.store(true, Ordering::Release);
                SHM_CLOSING.store(true, Ordering::SeqCst);
                1
            }
            _ => 1,
        }
    }

    #[cfg(test)]
    pub(crate) mod test_helpers {
        use super::*;

        static TEST_SHM_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        pub(crate) struct ScopedTestShm {
            _lock: std::sync::MutexGuard<'static, ()>,
        }

        impl ScopedTestShm {
            pub(crate) fn install(shm: &mut SharedVirtInputState) -> Self {
                let lock = TEST_SHM_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                SHM_CLOSING.store(false, Ordering::SeqCst);
                SHM_PTR.store(shm as *mut SharedVirtInputState, Ordering::SeqCst);
                Self { _lock: lock }
            }
        }

        impl Drop for ScopedTestShm {
            fn drop(&mut self) {
                SHM_PTR.store(null_mut(), Ordering::SeqCst);
                SHM_CLOSING.store(false, Ordering::SeqCst);
            }
        }
    }

    #[cfg(test)]
    mod win_tests {
        use super::test_helpers::ScopedTestShm as ScopedShmTestGuard;
        use super::*;
        use core::mem::MaybeUninit;

        #[test]
        fn rawinput_structs_match_win64_abi_sizes() {
            #[cfg(target_pointer_width = "64")]
            {
                assert_eq!(size_of::<RAWINPUTHEADER>(), 24);
                assert_eq!(size_of::<RAWMOUSE>(), 24);
                assert_eq!(size_of::<RAWKEYBOARD>(), 16);
                assert_eq!(size_of::<RAWINPUT>(), 48);
            }
            #[cfg(target_pointer_width = "32")]
            {
                assert_eq!(size_of::<RAWINPUTHEADER>(), 16);
                assert_eq!(size_of::<RAWMOUSE>(), 24);
                assert_eq!(size_of::<RAWKEYBOARD>(), 16);
                assert_eq!(size_of::<RAWINPUT>(), 40);
            }
        }

        #[test]
        fn tls_rawinput_stack_supports_nested_reentrancy_without_static_mut() {
            let p1 = RAWINPUT {
                header: RAWINPUTHEADER {
                    dw_type: RIM_TYPEMOUSE,
                    dw_size: (size_of::<RAWINPUTHEADER>() + size_of::<RAWMOUSE>()) as DWORD,
                    h_device: 0x11,
                    w_param: RIM_INPUT,
                },
                data: RAWINPUT_DATA {
                    mouse: RAWMOUSE {
                        us_flags: 0,
                        _pad: 0,
                        us_button_flags: RI_MOUSE_LEFT_BUTTON_DOWN,
                        us_button_data: 0,
                        ul_raw_buttons: 0,
                        l_last_x: 12,
                        l_last_y: -7,
                        ul_extra_information: 0,
                    },
                },
            };
            let p2 = RAWINPUT {
                header: RAWINPUTHEADER {
                    dw_type: RIM_TYPEKEYBOARD,
                    dw_size: (size_of::<RAWINPUTHEADER>() + size_of::<RAWKEYBOARD>()) as DWORD,
                    h_device: 0x22,
                    w_param: RIM_INPUT,
                },
                data: RAWINPUT_DATA {
                    keyboard: RAWKEYBOARD {
                        make_code: 0x1E,
                        flags: RI_KEY_MAKE,
                        reserved: 0,
                        vkey: 0x41,
                        message: WM_KEYDOWN,
                        extra_information: 0,
                    },
                },
            };

            let (h1, g1) = push_synth_rawinput(p1).expect("outer slot");
            let (h2, g2) = push_synth_rawinput(p2).expect("nested slot");
            assert_ne!(h1, h2);

            // Both handles resolve independently via `detour_get_raw_input_data`.
            let mut out1: RAWINPUT = unsafe { zeroed() };
            let mut sz1 = size_of::<RAWINPUT>() as UINT;
            // SAFETY: Valid stack buffers passed to synthetic `GetRawInputData` detour.
            let n1 = unsafe {
                detour_get_raw_input_data(
                    h1,
                    RID_INPUT,
                    (&mut out1 as *mut RAWINPUT) as *mut c_void,
                    &mut sz1,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            assert_eq!(n1, p1.header.dw_size);
            // SAFETY: `dw_type == RIM_TYPEMOUSE` selects `mouse` union variant.
            unsafe {
                assert_eq!(out1.data.mouse.l_last_x, 12);
                assert_eq!(out1.data.mouse.l_last_y, -7);
            }

            let mut out2: RAWINPUT = unsafe { zeroed() };
            let mut sz2 = size_of::<RAWINPUT>() as UINT;
            // SAFETY: Valid stack buffers passed to synthetic `GetRawInputData` detour.
            let n2 = unsafe {
                detour_get_raw_input_data(
                    h2,
                    RID_INPUT,
                    (&mut out2 as *mut RAWINPUT) as *mut c_void,
                    &mut sz2,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            assert_eq!(n2, p2.header.dw_size);
            // SAFETY: `dw_type == RIM_TYPEKEYBOARD` selects `keyboard` union variant.
            unsafe {
                assert_eq!(out2.data.keyboard.vkey, 0x41);
            }

            // Undersized buffer must report required size AND set ERROR_INSUFFICIENT_BUFFER.
            let mut tiny = [0u8; 4];
            let mut tiny_sz = tiny.len() as UINT;
            // SAFETY: Valid stack buffer with matching byte length.
            let ret_tiny = unsafe {
                SetLastError(0);
                detour_get_raw_input_data(
                    h1,
                    RID_INPUT,
                    tiny.as_mut_ptr() as *mut c_void,
                    &mut tiny_sz,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            assert_eq!(ret_tiny, u32::MAX);
            assert_eq!(tiny_sz, p1.header.dw_size);
            // SAFETY: Reading thread last-error immediately after `detour_get_raw_input_data`.
            assert_eq!(unsafe { GetLastError() }, ERROR_INSUFFICIENT_BUFFER);

            drop(g2);
            assert!(read_synth_rawinput(h2).is_none());
            assert!(read_synth_rawinput(h1).is_some());
            drop(g1);
            assert!(read_synth_rawinput(h1).is_none());
        }

        #[test]
        fn shm_guard_blocks_access_when_closing_and_tracks_in_flight_count() {
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x1111, 10, 20);
            shm.active.store(1, Ordering::Release);
            let _test_guard = ScopedShmTestGuard::install(shm);

            assert_eq!(IN_FLIGHT_DETOURS.load(Ordering::SeqCst), 0);
            {
                let g = active_shm().expect("active shm guard");
                assert_eq!(IN_FLIGHT_DETOURS.load(Ordering::SeqCst), 1);
                assert_eq!(g.cursor_screen_x.load(Ordering::Acquire), 10);
            }
            assert_eq!(IN_FLIGHT_DETOURS.load(Ordering::SeqCst), 0);

            SHM_CLOSING.store(true, Ordering::SeqCst);
            assert!(active_shm().is_none());
            assert_eq!(IN_FLIGHT_DETOURS.load(Ordering::SeqCst), 0);
        }

        #[test]
        fn drag_lifecycle_and_clip_cursor_retention_work_across_detours() {
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x2222, 300, 600);
            shm.active.store(1, Ordering::Release);
            let _guard = ScopedShmTestGuard::install(shm);

            // ClipCursor stores virtual clip rect without trapping physical OS cursor
            let clip = RECT {
                left: 10,
                top: 20,
                right: 810,
                bottom: 620,
            };
            let mut out_clip = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            // SAFETY: Valid stack `RECT` pointers.
            unsafe {
                assert_eq!(detour_clip_cursor(&clip), 1);
                assert_eq!(detour_get_clip_cursor(&mut out_clip), 1);
            }
            assert_eq!(
                (out_clip.left, out_clip.top, out_clip.right, out_clip.bottom),
                (10, 20, 810, 620)
            );

            // Press VK_LBUTTON and verify all 3 Win32 key-state APIs agree
            let mut kb = [0u8; 256];
            shm.set_key_down(VK_LBUTTON, true);
            // SAFETY: Valid stack buffer for `GetKeyboardState`.
            unsafe {
                assert_ne!(
                    detour_get_async_key_state(VK_LBUTTON as i32) & (0x8000u16 as SHORT),
                    0
                );
                assert_ne!(
                    detour_get_key_state(VK_LBUTTON as i32) & (0x8000u16 as SHORT),
                    0
                );
                assert_eq!(detour_get_keyboard_state(kb.as_mut_ptr()), 1);
                assert_ne!(kb[VK_LBUTTON] & 0x80, 0);
            }
            assert_ne!(mouse_wparam_from_shm(shm) & MK_LBUTTON, 0);

            shm.set_key_down(VK_LBUTTON, false);
            // SAFETY: Valid stack buffer for `GetKeyboardState`.
            unsafe {
                assert_eq!(
                    detour_get_async_key_state(VK_LBUTTON as i32) & (0x8000u16 as SHORT),
                    0
                );
                assert_eq!(detour_get_keyboard_state(kb.as_mut_ptr()), 1);
                assert_eq!(kb[VK_LBUTTON] & 0x80, 0);
            }
        }

        #[test]
        fn ctrl_left_click_modifier_aliasing_and_canonical_scan_codes() {
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x3333, 640, 360);
            shm.active.store(1, Ordering::Release);
            let _guard = ScopedShmTestGuard::install(shm);

            shm.set_key_down(VK_CONTROL, true);
            shm.set_key_down(VK_LBUTTON, true);
            let mut kb = [0u8; 256];
            // SAFETY: Valid 256-byte stack buffer.
            unsafe {
                assert_ne!(
                    detour_get_async_key_state(VK_CONTROL as i32) & (0x8000u16 as SHORT),
                    0
                );
                assert_ne!(
                    detour_get_async_key_state(VK_LCONTROL as i32) & (0x8000u16 as SHORT),
                    0
                );
                assert_eq!(detour_get_keyboard_state(kb.as_mut_ptr()), 1);
                assert_ne!(kb[VK_CONTROL] & 0x80, 0);
                assert_ne!(kb[VK_LCONTROL] & 0x80, 0);
            }
            assert_ne!(mouse_wparam_from_shm(shm) & MK_CONTROL, 0);

            shm.set_key_down(VK_CONTROL, false);
            shm.set_key_down(VK_LBUTTON, false);
            assert_eq!(mouse_wparam_from_shm(shm) & MK_CONTROL, 0);
            assert_eq!(
                canonical_modifier_wm_vk_and_scan(VK_LCONTROL as u32, 0),
                (VK_CONTROL as u32, 0x1D, false)
            );
            assert_eq!(
                canonical_modifier_wm_vk_and_scan(VK_RCONTROL as u32, 0),
                (VK_CONTROL as u32, 0x1D, true)
            );
            assert_eq!(
                canonical_modifier_wm_vk_and_scan(VK_LSHIFT as u32, 0),
                (VK_SHIFT as u32, 0x2A, false)
            );
            assert_eq!(
                canonical_modifier_wm_vk_and_scan(VK_RSHIFT as u32, 0),
                (VK_SHIFT as u32, 0x36, false)
            );
            assert_eq!(
                canonical_modifier_wm_vk_and_scan(VK_LMENU as u32, 0),
                (VK_MENU as u32, 0x38, false)
            );
            assert_eq!(
                canonical_modifier_wm_vk_and_scan(VK_RMENU as u32, 0),
                (VK_MENU as u32, 0x38, true)
            );
            // Verify syskey context bit (bit 29) & extended bit (bit 24)
            let lp_rctrl = build_key_lparam(VK_CONTROL as u32, 0x1D, true, false, false) as u32;
            assert_ne!(lp_rctrl & (1 << 24), 0, "RCtrl must set E0 extended bit");
            let lp_sys = build_key_lparam(0x73, 0, false, false, true) as u32;
            assert_ne!(lp_sys & (1 << 29), 0, "SYSKEY must set bit 29 context code");
            // Verify XButton MK_* bits in mouse_wparam_from_shm
            shm.set_key_down(VK_XBUTTON1, true);
            shm.set_key_down(VK_XBUTTON2, true);
            let wp_x = mouse_wparam_from_shm(shm);
            assert_ne!(wp_x & MK_XBUTTON1, 0);
            assert_ne!(wp_x & MK_XBUTTON2, 0);
            shm.set_key_down(VK_XBUTTON1, false);
            shm.set_key_down(VK_XBUTTON2, false);
        }

        #[test]
        fn get_async_key_state_latch_consumes_once_and_get_message_pos_returns_virtual_coords() {
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x4444, 123, -45);
            shm.reserved_flags
                .store(SHM_FLAG_SPOOF_WINDOW_VISIBILITY, Ordering::Release);
            shm.active.store(1, Ordering::Release);
            let _guard = ScopedShmTestGuard::install(shm);

            // 1. GetMessagePos returns packed virtual (x, y) even for negative coordinates
            // SAFETY: Calling detour directly under scoped test SHM.
            let pos = unsafe { detour_get_message_pos() };
            assert_eq!((pos & 0xFFFF) as u16 as i16 as i32, 123);
            assert_eq!(((pos >> 16) & 0xFFFF) as u16 as i16 as i32, -45);

            // 2. IsWindowVisible / IsIconic spoof target_hwnd when flag is enabled
            // SAFETY: Calling detours directly under scoped test SHM.
            unsafe {
                assert_eq!(detour_is_window_visible(0x4444), 1);
                assert_eq!(detour_is_iconic(0x4444), 0);
            }

            // 3. GetAsyncKeyState latch semantics:
            //    press -> 1st poll 0x8001, 2nd poll while held 0x8000
            shm.set_key_down(0x41, true);
            // SAFETY: Calling detour directly under scoped test SHM.
            let first = unsafe { detour_get_async_key_state(0x41) } as u16;
            let second = unsafe { detour_get_async_key_state(0x41) } as u16;
            assert_eq!(first, 0x8001);
            assert_eq!(second, 0x8000);

            //    release -> 0x0000
            shm.set_key_down(0x41, false);
            assert_eq!(unsafe { detour_get_async_key_state(0x41) } as u16, 0x0000);

            //    press + release before poll -> 1st poll 0x0001 (latched!), 2nd poll 0x0000
            shm.set_key_down(0x42, true);
            shm.set_key_down(0x42, false);
            assert_eq!(unsafe { detour_get_async_key_state(0x42) } as u16, 0x0001);
            assert_eq!(unsafe { detour_get_async_key_state(0x42) } as u16, 0x0000);
        }

        #[test]
        fn raw_input_buffer_detour_handles_size_query_insufficient_buffer_and_batch_drain() {
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x5555, 100, 100);
            shm.active.store(1, Ordering::Release);
            let _guard = ScopedShmTestGuard::install(shm);
            clear_raw_buffer_queue();

            for (dx, dy) in [(15, -5), (-20, 8)] {
                enqueue_raw_buffer_pkt(RAWINPUT {
                    header: RAWINPUTHEADER {
                        dw_type: RIM_TYPEMOUSE,
                        dw_size: (size_of::<RAWINPUTHEADER>() + size_of::<RAWMOUSE>()) as DWORD,
                        h_device: 0x11,
                        w_param: RIM_INPUT,
                    },
                    data: RAWINPUT_DATA {
                        mouse: RAWMOUSE {
                            us_flags: 0,
                            _pad: 0,
                            us_button_flags: 0,
                            us_button_data: 0,
                            ul_raw_buttons: 0,
                            l_last_x: dx,
                            l_last_y: dy,
                            ul_extra_information: 0,
                        },
                    },
                });
            }

            // 1. Size query with pData == null
            let mut needed: UINT = 0;
            // SAFETY: Standard size-query call to `GetRawInputBuffer` detour.
            let ret_sz = unsafe {
                detour_get_raw_input_buffer(
                    null_mut(),
                    &mut needed,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            assert_eq!(ret_sz, 0);
            assert_eq!(needed as usize, size_of::<RAWINPUT>() * 2);

            // 2. Too-small buffer returns u32::MAX and reports required size
            let mut tiny = [0u8; 8];
            let mut tiny_sz = tiny.len() as UINT;
            // SAFETY: Valid stack buffer with matching byte length.
            let ret_tiny = unsafe {
                detour_get_raw_input_buffer(
                    tiny.as_mut_ptr() as *mut c_void,
                    &mut tiny_sz,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            assert_eq!(ret_tiny, u32::MAX);
            assert!(tiny_sz as usize >= size_of::<RAWINPUT>());

            // 3. Sufficient buffer drains both packets in FIFO order
            let mut buf = [0u8; 256];
            let mut buf_sz = buf.len() as UINT;
            // SAFETY: Valid 256-byte aligned stack buffer.
            let count = unsafe {
                detour_get_raw_input_buffer(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut buf_sz,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            assert_eq!(count, 2);
            // SAFETY: `count == 2` guarantees two `RAWINPUT` structs were copied at aligned offsets.
            unsafe {
                let p0 = core::ptr::read_unaligned(buf.as_ptr() as *const RAWINPUT);
                let step0 = rawinput_aligned_size(p0.header.dw_size);
                let p1 = core::ptr::read_unaligned(buf.as_ptr().add(step0) as *const RAWINPUT);
                assert_eq!((p0.data.mouse.l_last_x, p0.data.mouse.l_last_y), (15, -5));
                assert_eq!((p1.data.mouse.l_last_x, p1.data.mouse.l_last_y), (-20, 8));
            }

            // 4. Subsequent drain returns 0
            // SAFETY: Valid stack buffer.
            let count_empty = unsafe {
                detour_get_raw_input_buffer(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut buf_sz,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            assert_eq!(count_empty, 0);

            // 5. ClipCursor clamping keeps relative deltas inside clip rect
            let clip = RECT {
                left: 50,
                top: 60,
                right: 250,
                bottom: 260,
            };
            // SAFETY: Valid stack `RECT`.
            assert_eq!(unsafe { detour_clip_cursor(&clip) }, 1);
            assert_eq!(clamp_virtual_cursor_screen(shm, 0, 9999, -9999), (249, 60));
            assert_eq!(clamp_virtual_cursor_screen(shm, 0, 120, 180), (120, 180));
        }

        #[test]
        fn raw_input_buffer_null_query_on_empty_queue_returns_at_least_one_rawinput() {
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x5556, 0, 0);
            shm.active.store(1, Ordering::Release);
            let _guard = ScopedShmTestGuard::install(shm);
            clear_raw_buffer_queue();

            let mut needed: UINT = 0;
            // SAFETY: Standard size-query call to `GetRawInputBuffer(NULL, ...)`.
            let ret = unsafe {
                detour_get_raw_input_buffer(
                    null_mut(),
                    &mut needed,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            assert_eq!(ret, 0);
            assert!(
                (needed as usize) >= size_of::<RAWINPUT>(),
                "empty-queue GetRawInputBuffer(NULL) must report >= size_of::<RAWINPUT>()"
            );
        }

        #[test]
        fn lshift_does_not_bleed_into_rshift_and_release_does_not_false_latch() {
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x5557, 0, 0);
            shm.active.store(1, Ordering::Release);
            let _guard = ScopedShmTestGuard::install(shm);

            shm.set_key_down(VK_LSHIFT, true);
            // SAFETY: Calling detours directly under scoped test SHM.
            unsafe {
                assert_ne!(
                    detour_get_async_key_state(VK_LSHIFT as i32) & (0x8000u16 as SHORT),
                    0
                );
                assert_ne!(
                    detour_get_async_key_state(VK_SHIFT as i32) & (0x8000u16 as SHORT),
                    0
                );
                assert_eq!(
                    detour_get_async_key_state(VK_RSHIFT as i32),
                    0,
                    "VK_LSHIFT must never light up VK_RSHIFT"
                );
            }

            // Hold both LSHIFT and RSHIFT, drain latches, then release LSHIFT: must NOT re-latch VK_SHIFT
            shm.set_key_down(VK_RSHIFT, true);
            // SAFETY: Draining latch bits under scoped test SHM.
            unsafe {
                let _ = detour_get_async_key_state(VK_SHIFT as i32);
                let _ = detour_get_async_key_state(VK_LSHIFT as i32);
                let _ = detour_get_async_key_state(VK_RSHIFT as i32);
            }
            shm.set_key_down(VK_LSHIFT, false);
            // SAFETY: Calling detour directly under scoped test SHM.
            let shift_after_release = unsafe { detour_get_async_key_state(VK_SHIFT as i32) } as u16;
            assert_eq!(
                shift_after_release, 0x8000,
                "releasing VK_LSHIFT while VK_RSHIFT held must keep VK_SHIFT down with zero false latch"
            );

            // Single-layer aliasing: holding LSHIFT + generic SHIFT and releasing generic SHIFT
            // must NOT prematurely clear LSHIFT, and pressing generic SHIFT must NOT double-latch!
            shm.set_key_down(VK_RSHIFT, false);
            shm.set_key_down(VK_LSHIFT, true);
            shm.set_key_down(VK_SHIFT, true);
            shm.set_key_down(VK_SHIFT, false);
            // SAFETY: Calling detour directly under scoped test SHM.
            assert_ne!(
                unsafe { detour_get_async_key_state(VK_LSHIFT as i32) } & (0x8000u16 as SHORT),
                0,
                "releasing generic VK_SHIFT must not clear VK_LSHIFT"
            );
            shm.set_key_down(VK_LSHIFT, false);
            // SAFETY: Draining latches before testing single-latch behavior.
            unsafe {
                let _ = detour_get_async_key_state(VK_LSHIFT as i32);
                let _ = detour_get_async_key_state(VK_RSHIFT as i32);
                let _ = detour_get_async_key_state(VK_SHIFT as i32);
            }
            shm.set_key_down(VK_SHIFT, true);
            // SAFETY: Calling detours directly under scoped test SHM.
            let r_poll = unsafe { detour_get_async_key_state(VK_RSHIFT as i32) } as u16;
            let l_poll = unsafe { detour_get_async_key_state(VK_LSHIFT as i32) } as u16;
            assert_eq!(
                r_poll, 0x8001,
                "first L/R poll consumes generic VK_SHIFT latch"
            );
            assert_eq!(
                l_poll, 0x8000,
                "second L/R poll must NOT observe a duplicate latch"
            );
            shm.set_key_down(VK_SHIFT, false);
        }

        thread_local! {
            static MOCK_WNDPROC_LOG: RefCell<Vec<(HWND, UINT, WPARAM, LPARAM)>> =
                const { RefCell::new(Vec::new()) };
        }

        unsafe extern "system" fn mock_wndproc(
            hwnd: HWND,
            msg: UINT,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            let _ = MOCK_WNDPROC_LOG.try_with(|log| {
                log.borrow_mut().push((hwnd, msg, wparam, lparam));
            });
            0
        }

        #[test]
        fn evt_release_all_retarget_hwnd_live_cursor_wheel_and_wndproc_table_isolation() {
            let class_w = to_wide_null("STATIC");
            let title_w = to_wide_null("");
            // SAFETY: Creating an invisible message-capable test window owned by this thread.
            let h_src = unsafe {
                CreateWindowExW(
                    0,
                    class_w.as_ptr(),
                    title_w.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                )
            };
            assert_ne!(h_src, 0, "CreateWindowExW(STATIC) for h_src must succeed");
            let h_src_u64 = hwnd_to_u64(h_src);

            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(h_src_u64, 321, 654);
            shm.active.store(1, Ordering::Release);
            let _guard = ScopedShmTestGuard::install(shm);

            // 1. Per-HWND WndProc table isolates H1 and H2 (overlay-safe)
            set_orig_wndproc(0x1111, 0xAAA1);
            set_orig_wndproc(0x2222, 0xBBB2);
            assert_eq!(lookup_orig_wndproc(0x1111), 0xAAA1);
            assert_eq!(lookup_orig_wndproc(0x2222), 0xBBB2);
            assert_eq!(remove_orig_wndproc(0x1111), 0xAAA1);
            assert_eq!(lookup_orig_wndproc(0x2222), 0xBBB2);
            assert_eq!(remove_orig_wndproc(0x2222), 0xBBB2);

            let orig = mock_wndproc as *const () as isize;

            // 2. EVT_MOUSE_WHEEL with EVT_FLAG_USE_LIVE_CURSOR preserves live cursor coords
            MOCK_WNDPROC_LOG.with(|l| l.borrow_mut().clear());
            LATE_ACTIVATE_SENT.store(true, Ordering::Release);
            // SAFETY: Calling UI dispatch helper with local `mock_wndproc` and live `h_src`.
            let stop_wheel = unsafe {
                dispatch_single_event_on_ui_thread(
                    orig,
                    h_src,
                    shm,
                    VirtInputEvent::with_flags(
                        EVT_MOUSE_WHEEL,
                        EVT_FLAG_USE_LIVE_CURSOR,
                        0,
                        0,
                        120,
                    ),
                )
            };
            assert!(!stop_wheel);
            assert_eq!(
                (
                    shm.cursor_screen_x.load(Ordering::Acquire),
                    shm.cursor_screen_y.load(Ordering::Acquire)
                ),
                (321, 654)
            );
            MOCK_WNDPROC_LOG.with(|l| {
                let log = l.borrow();
                assert!(log.iter().any(|&(h, m, _, lp)| h == h_src
                    && m == WM_MOUSEWHEEL
                    && lp == make_lparam(321, 654)));
            });

            // 3. EVT_RELEASE_ALL clears stale RAW_BUFFER_QUEUE entries BEFORE releasing, emits
            //    canonical WM_KEYUP + WM_*BUTTONUP + WM_INPUT, and retains the synthetic release
            //    packets in RAW_BUFFER_QUEUE for GetRawInputBuffer consumers.
            clear_raw_buffer_queue();
            enqueue_raw_buffer_pkt(RAWINPUT {
                header: RAWINPUTHEADER {
                    dw_type: RIM_TYPEMOUSE,
                    dw_size: (size_of::<RAWINPUTHEADER>() + size_of::<RAWMOUSE>()) as DWORD,
                    h_device: 0x11,
                    w_param: RIM_INPUT,
                },
                data: RAWINPUT_DATA {
                    mouse: RAWMOUSE {
                        us_flags: 0,
                        _pad: 0,
                        us_button_flags: 0,
                        us_button_data: 0,
                        ul_raw_buttons: 0,
                        l_last_x: 999,
                        l_last_y: -999,
                        ul_extra_information: 0,
                    },
                },
            });
            shm.set_key_down(VK_RSHIFT, true);
            shm.set_key_down(0x41, true);
            shm.set_key_down(VK_LBUTTON, true);
            MOCK_WNDPROC_LOG.with(|l| l.borrow_mut().clear());
            // SAFETY: Calling UI dispatch helper with local `mock_wndproc` and live `h_src`.
            let stop_rel = unsafe {
                dispatch_single_event_on_ui_thread(
                    orig,
                    h_src,
                    shm,
                    VirtInputEvent::new(EVT_RELEASE_ALL, 0, 0, 0),
                )
            };
            assert!(!stop_rel);
            assert_eq!(shm.read_key_state(0x41), 0);
            assert_eq!(shm.read_key_state(VK_RSHIFT as i32), 0);
            assert_eq!(shm.read_key_state(VK_LBUTTON as i32), 0);
            MOCK_WNDPROC_LOG.with(|l| {
                let log = l.borrow();
                assert!(log.iter().any(|&(_, m, _, _)| m == WM_LBUTTONUP));
                assert!(log.iter().any(|&(_, m, wp, lp)| {
                    m == WM_KEYUP && wp == VK_SHIFT && (((lp as u32) >> 16) & 0xFF) == 0x36
                }));
                assert!(log.iter().any(|&(_, m, wp, _)| m == WM_KEYUP && wp == 0x41));
                assert!(log.iter().filter(|&&(_, m, _, _)| m == WM_INPUT).count() >= 3);
            });
            // Verify RAW_BUFFER_QUEUE still holds the 3 synthetic release packets (and NOT the stale 999 delta).
            let mut raw_buf = [0u8; 512];
            let mut raw_buf_sz = raw_buf.len() as UINT;
            // SAFETY: Valid 512-byte stack buffer passed to `GetRawInputBuffer` detour.
            let rel_pkt_count = unsafe {
                detour_get_raw_input_buffer(
                    raw_buf.as_mut_ptr() as *mut c_void,
                    &mut raw_buf_sz,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            assert_eq!(
                rel_pkt_count, 3,
                "EVT_RELEASE_ALL must retain its 3 synthetic release packets in RAW_BUFFER_QUEUE"
            );
            let mut offset = 0usize;
            let mut saw_lbtn_up = false;
            let mut saw_a_up = false;
            let mut saw_rshift_up = false;
            for _ in 0..rel_pkt_count {
                // SAFETY: `detour_get_raw_input_buffer` copied `rel_pkt_count` aligned `RAWINPUT` structs.
                let pkt = unsafe {
                    core::ptr::read_unaligned(raw_buf.as_ptr().add(offset) as *const RAWINPUT)
                };
                offset += rawinput_aligned_size(pkt.header.dw_size);
                if pkt.header.dw_type == RIM_TYPEMOUSE {
                    // SAFETY: `dw_type == RIM_TYPEMOUSE` selects the `mouse` union variant.
                    let m = unsafe { pkt.data.mouse };
                    assert_ne!(m.l_last_x, 999, "stale pre-release packet must be cleared");
                    if m.us_button_flags == RI_MOUSE_LEFT_BUTTON_UP {
                        saw_lbtn_up = true;
                    }
                } else if pkt.header.dw_type == RIM_TYPEKEYBOARD {
                    // SAFETY: `dw_type == RIM_TYPEKEYBOARD` selects the `keyboard` union variant.
                    let k = unsafe { pkt.data.keyboard };
                    assert_ne!(
                        k.flags & RI_KEY_BREAK,
                        0,
                        "release packet must have RI_KEY_BREAK"
                    );
                    if k.vkey == 0x41 {
                        saw_a_up = true;
                    } else if k.vkey == VK_SHIFT as WORD && k.make_code == 0x36 {
                        saw_rshift_up = true;
                    }
                }
            }
            assert!(saw_lbtn_up && saw_a_up && saw_rshift_up);

            // 4a. EVT_RETARGET_HWND with an invalid/stale HWND must NOT overwrite `target_hwnd`
            VIRTUAL_FOCUS_HWND.store(0x9999, Ordering::Release);
            LATE_ACTIVATE_SENT.store(true, Ordering::Release);
            // SAFETY: Calling UI dispatch helper with invalid `0x2222` HWND.
            let stop_invalid = unsafe {
                dispatch_single_event_on_ui_thread(
                    orig,
                    h_src,
                    shm,
                    VirtInputEvent::new(EVT_RETARGET_HWND, 0x2222, 0, 0),
                )
            };
            assert!(!stop_invalid, "invalid HWND retarget must not abort batch");
            assert_eq!(shm.target_hwnd.load(Ordering::Acquire), h_src_u64);
            assert_eq!(VIRTUAL_FOCUS_HWND.load(Ordering::Acquire), 0x9999);
            assert!(LATE_ACTIVATE_SENT.load(Ordering::Acquire));

            // 4b. EVT_RETARGET_HWND with a real live HWND clears focus/activate state, subclasses
            //     the new window under SUBCLASS_LOCK, and signals batch stop so queued events for
            //     H2 are NOT dispatched on old H1
            // SAFETY: Creating an invisible message-capable test window owned by this thread.
            let h_real = unsafe {
                CreateWindowExW(
                    0,
                    class_w.as_ptr(),
                    title_w.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                )
            };
            assert_ne!(h_real, 0, "CreateWindowExW(STATIC) must succeed");
            let h_u64 = hwnd_to_u64(h_real);
            let h_lo = (h_u64 & 0xFFFF_FFFF) as u32 as i32;
            let h_hi = ((h_u64 >> 32) & 0xFFFF_FFFF) as u32 as i32;

            assert!(shm.push_event(VirtInputEvent::new(EVT_RETARGET_HWND, h_lo, h_hi, 0)));
            assert!(shm.push_event(VirtInputEvent::new(EVT_ACTIVATE_WINDOW, 0, 0, 0)));

            let mut drained = 0usize;
            while let Some(evt) = shm.pop_event() {
                // SAFETY: Calling UI dispatch helper with local `mock_wndproc`.
                let stop = unsafe { dispatch_single_event_on_ui_thread(orig, h_src, shm, evt) };
                drained += 1;
                if stop {
                    break;
                }
            }
            assert_eq!(
                drained, 1,
                "dispatch loop must break right after EVT_RETARGET_HWND"
            );
            assert_eq!(shm.target_hwnd.load(Ordering::Acquire), h_u64);
            assert_eq!(VIRTUAL_FOCUS_HWND.load(Ordering::Acquire), 0);
            assert!(!LATE_ACTIVATE_SENT.load(Ordering::Acquire));
            assert_eq!(
                shm.pop_event(),
                Some(VirtInputEvent::new(EVT_ACTIVATE_WINDOW, 0, 0, 0)),
                "subsequent queued event must remain in ring for H2"
            );

            // Clean up real windows before dropping test SHM guard.
            safe_unsubclass_window(h_real);
            SUBCLASSED_HWND.store(0, Ordering::Release);
            // SAFETY: Destroying test-owned windows after restoring original WndProc.
            unsafe {
                DestroyWindow(h_real);
                DestroyWindow(h_src);
            }
        }

        thread_local! {
            static DESTROY_ON_MSG: core::cell::Cell<UINT> = const { core::cell::Cell::new(0) };
        }

        unsafe extern "system" fn destroying_wndproc(
            hwnd: HWND,
            msg: UINT,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            let _ = MOCK_WNDPROC_LOG.try_with(|log| {
                log.borrow_mut().push((hwnd, msg, wparam, lparam));
            });
            if DESTROY_ON_MSG.get() == msg {
                DESTROY_ON_MSG.set(0);
                // SAFETY: Destroying test-owned window synchronously inside its mock WndProc.
                unsafe { DestroyWindow(hwnd) };
            }
            0
        }

        unsafe extern "system" fn mock_orig_get_raw_input_data(
            _h_raw_input: HRAWINPUT,
            _ui_command: UINT,
            _p_data: *mut c_void,
            _pcb_size: *mut UINT,
            _cb_size_header: UINT,
        ) -> UINT {
            0x1234
        }

        #[test]
        fn destroyed_hwnd_aborts_dispatch_and_empty_synth_handle_forwards_to_orig() {
            let class_w = to_wide_null("STATIC");
            let title_w = to_wide_null("");
            let create_hidden = || {
                // SAFETY: Creating an invisible message-capable test window owned by this thread.
                let h = unsafe {
                    CreateWindowExW(
                        0,
                        class_w.as_ptr(),
                        title_w.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        null_mut(),
                    )
                };
                assert_ne!(h, 0);
                h
            };

            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            let h1 = create_hidden();
            shm.init_fresh(hwnd_to_u64(h1), 100, 100);
            shm.active.store(1, Ordering::Release);
            let _guard = ScopedShmTestGuard::install(shm);

            let orig = destroying_wndproc as *const () as isize;
            LATE_ACTIVATE_SENT.store(true, Ordering::Release);

            // 1. WM_KEYDOWN destroys h1 -> skip follow-up WM_INPUT and break WM_VIRT_INPUT_DISPATCH loop.
            set_orig_wndproc(h1, orig);
            assert!(shm.push_event(VirtInputEvent::new(EVT_KEY_DOWN, 0x41, 0x1E, 0)));
            assert!(shm.push_event(VirtInputEvent::new(EVT_KEY_DOWN, 0x42, 0x30, 0)));
            MOCK_WNDPROC_LOG.with(|l| l.borrow_mut().clear());
            DESTROY_ON_MSG.set(WM_KEYDOWN);
            // SAFETY: Calling `hook_wndproc` directly on UI thread for live test window `h1`.
            unsafe { hook_wndproc(h1, WM_VIRT_INPUT_DISPATCH, 0, 0) };
            remove_orig_wndproc(h1);
            // SAFETY: `IsWindow` safely validates arbitrary `HWND`.
            assert_eq!(unsafe { IsWindow(h1) }, 0);
            MOCK_WNDPROC_LOG.with(|l| {
                let log = l.borrow();
                assert_eq!(
                    log.len(),
                    1,
                    "no WM_INPUT or 2nd event may run after DestroyWindow: {log:?}"
                );
                assert_eq!(log[0].1, WM_KEYDOWN);
                assert_eq!(log[0].2, 0x41);
            });
            assert_eq!(
                shm.pop_event(),
                Some(VirtInputEvent::new(EVT_KEY_DOWN, 0x42, 0x30, 0)),
                "2nd event must remain unpopped after dispatch loop breaks on destroyed hwnd"
            );

            // 2. EVT_RAW_MOUSE_DELTA where WM_INPUT destroys h2 -> skip follow-up WM_MOUSEMOVE.
            let h2 = create_hidden();
            MOCK_WNDPROC_LOG.with(|l| l.borrow_mut().clear());
            DESTROY_ON_MSG.set(WM_INPUT);
            // SAFETY: Calling UI dispatch helper on live test window `h2`.
            unsafe {
                dispatch_single_event_on_ui_thread(
                    orig,
                    h2,
                    shm,
                    VirtInputEvent::new(EVT_RAW_MOUSE_DELTA, 10, -5, 0),
                );
            }
            // SAFETY: `IsWindow` safely validates arbitrary `HWND`.
            assert_eq!(unsafe { IsWindow(h2) }, 0);
            MOCK_WNDPROC_LOG.with(|l| {
                let log = l.borrow();
                assert_eq!(log.len(), 1);
                assert_eq!(log[0].1, WM_INPUT);
            });

            // 3. EVT_RELEASE_ALL where first WM_KEYUP destroys h3 -> stop loop, still clear SHM.
            let h3 = create_hidden();
            shm.set_key_down(0x41, true);
            shm.set_key_down(0x42, true);
            MOCK_WNDPROC_LOG.with(|l| l.borrow_mut().clear());
            DESTROY_ON_MSG.set(WM_KEYUP);
            // SAFETY: Calling UI dispatch helper on live test window `h3`.
            unsafe {
                dispatch_single_event_on_ui_thread(
                    orig,
                    h3,
                    shm,
                    VirtInputEvent::new(EVT_RELEASE_ALL, 0, 0, 0),
                );
            }
            // SAFETY: `IsWindow` safely validates arbitrary `HWND`.
            assert_eq!(unsafe { IsWindow(h3) }, 0);
            assert_eq!(shm.read_key_state(0x41), 0);
            assert_eq!(shm.read_key_state(0x42), 0);
            MOCK_WNDPROC_LOG.with(|l| {
                let log = l.borrow();
                assert_eq!(log.len(), 1);
                assert_eq!(log[0].1, WM_KEYUP);
                assert_eq!(log[0].2, 0x41);
            });

            // 4. Finding #13: colliding HRAWINPUT with empty TLS slot forwards to ORIG_GET_RAW_INPUT_DATA.
            let prev = ORIG_GET_RAW_INPUT_DATA.swap(
                mock_orig_get_raw_input_data as *const () as *mut c_void,
                Ordering::AcqRel,
            );
            let mut sz: UINT = 0;
            // SAFETY: `ORIG_GET_RAW_INPUT_DATA` points to `mock_orig_get_raw_input_data`.
            let ret = unsafe {
                detour_get_raw_input_data(
                    SYNTH_RAWINPUT_HANDLE_BASE,
                    RID_INPUT,
                    null_mut(),
                    &mut sz,
                    size_of::<RAWINPUTHEADER>() as UINT,
                )
            };
            ORIG_GET_RAW_INPUT_DATA.store(prev, Ordering::Release);
            assert_eq!(
                ret, 0x1234,
                "unpopulated synthetic handle range must forward to original GetRawInputData"
            );
        }
    }
}
