//! Process-isolated DirectInput 8 (`dinput8.dll`) hook supporting both `x64` and `x86` (WoW64).
//!
//! Uses lazy module detection (`GetModuleHandleW("dinput8.dll")` only — never force-loads
//! `dinput8.dll` into processes that do not use DirectInput) and hooks:
//! - `DirectInput8Create`
//! - `IDirectInput8{A,W}::CreateDevice`
//! - `IDirectInputDevice8{A,W}::{Acquire, Poll, GetDeviceState, GetDeviceData, SetCooperativeLevel}`
//!
//! When virtual input is active (`active == 1`), provides isolated virtual keyboard (`DIK_*` 256B),
//! mouse (`DIMOUSESTATE` / `DIMOUSESTATE2` + buffered `GetDeviceData`), and gamepad
//! (`DIJOYSTATE` / `DIJOYSTATE2` backed by SHM XInput slot 0), and adjusts `SetCooperativeLevel`
//! from `DISCL_FOREGROUND | DISCL_EXCLUSIVE` to `DISCL_BACKGROUND | DISCL_NONEXCLUSIVE` so
//! hidden/unfocused windows continue receiving input without stealing OS focus.

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
#[cfg_attr(test, allow(dead_code))]
pub(crate) mod win_dinput {
    use crate::win_hook::active_shm_for_ext;
    use core::ffi::c_void;
    use core::ptr::{null, null_mut};
    use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, Ordering};
    use minhook::MinHook;
    use std::collections::VecDeque;
    use std::sync::{Mutex, OnceLock};
    use virt_input_protocol::{
        BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_X1, BTN_X2, GAMEPAD_BTN_A, GAMEPAD_BTN_B,
        GAMEPAD_BTN_BACK, GAMEPAD_BTN_DPAD_DOWN, GAMEPAD_BTN_DPAD_LEFT, GAMEPAD_BTN_DPAD_RIGHT,
        GAMEPAD_BTN_DPAD_UP, GAMEPAD_BTN_GUIDE, GAMEPAD_BTN_LEFT_SHOULDER, GAMEPAD_BTN_LEFT_THUMB,
        GAMEPAD_BTN_RIGHT_SHOULDER, GAMEPAD_BTN_RIGHT_THUMB, GAMEPAD_BTN_START, GAMEPAD_BTN_X,
        GAMEPAD_BTN_Y, GamepadState, SharedVirtInputState,
    };

    type DWORD = u32;
    type BYTE = u8;
    type LONG = i32;
    type HRESULT = i32;
    type HWND = isize;
    type HINSTANCE = isize;
    type HMODULE = isize;

    const DI_OK: HRESULT = 0;
    const E_POINTER: HRESULT = -2147467261i32; // 0x80004003
    const DIERR_INVALIDPARAM: HRESULT = -2147024809i32; // 0x80070057
    const DIRECTINPUT_VERSION: DWORD = 0x0800;

    const DISCL_EXCLUSIVE: DWORD = 0x0000_0001;
    const DISCL_NONEXCLUSIVE: DWORD = 0x0000_0002;
    const DISCL_FOREGROUND: DWORD = 0x0000_0004;
    const DISCL_BACKGROUND: DWORD = 0x0000_0008;
    const DISCL_NOWINKEY: DWORD = 0x0000_0010;

    const DIGDD_PEEK: DWORD = 0x0000_0001;
    const INFINITE: DWORD = 0xFFFF_FFFF;

    // DirectInput mouse object data offsets (`DIMOFS_*`)
    pub const DIMOFS_X: DWORD = 0;
    pub const DIMOFS_Y: DWORD = 4;
    pub const DIMOFS_Z: DWORD = 8;
    pub const DIMOFS_BUTTON0: DWORD = 12;
    pub const DIMOFS_BUTTON1: DWORD = 13;
    pub const DIMOFS_BUTTON2: DWORD = 14;
    pub const DIMOFS_BUTTON3: DWORD = 15;
    pub const DIMOFS_BUTTON4: DWORD = 16;

    // Win32 virtual keys used for mouse buttons and modifier aliasing
    const VK_LBUTTON: i32 = 0x01;
    const VK_RBUTTON: i32 = 0x02;
    const VK_MBUTTON: i32 = 0x04;
    const VK_XBUTTON1: i32 = 0x05;
    const VK_XBUTTON2: i32 = 0x06;
    const VK_SHIFT: i32 = 0x10;
    const VK_CONTROL: i32 = 0x11;
    const VK_MENU: i32 = 0x12;
    const VK_LSHIFT: i32 = 0xA0;
    const VK_RSHIFT: i32 = 0xA1;
    const VK_LCONTROL: i32 = 0xA2;
    const VK_RCONTROL: i32 = 0xA3;
    const VK_LMENU: i32 = 0xA4;
    const VK_RMENU: i32 = 0xA5;

    // COM vtable indices for IDirectInput8{A,W} and IDirectInputDevice8{A,W}
    const VTBL_IUNKNOWN_RELEASE: usize = 2;
    const VTBL_DI8_CREATE_DEVICE: usize = 3;
    const VTBL_DIDEV_ACQUIRE: usize = 7;
    const VTBL_DIDEV_GET_DEVICE_STATE: usize = 9;
    const VTBL_DIDEV_GET_DEVICE_DATA: usize = 10;
    const VTBL_DIDEV_SET_COOP_LEVEL: usize = 13;
    const VTBL_DIDEV_GET_DEVICE_INFO: usize = 15;
    const VTBL_DIDEV_POLL: usize = 25;

    // `DIDEVICEINSTANCE{A,W}` fixed sizes (identical on x86 and x64; `dwDevType` at byte offset 36).
    const DIDEVICEINSTANCEA_SIZE: DWORD = 580;
    const DIDEVICEINSTANCEW_SIZE: DWORD = 1100;
    const DI8DEVTYPE_MOUSE: DWORD = 0x12;
    const DI8DEVTYPE_KEYBOARD: DWORD = 0x13;
    const DI8DEVTYPE_JOYSTICK_MIN: DWORD = 0x14;
    const DI8DEVTYPE_JOYSTICK_MAX: DWORD = 0x18;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GUID {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    pub const IID_IDIRECTINPUT8A: GUID = GUID {
        data1: 0xBF79_8030,
        data2: 0x483A,
        data3: 0x4DA2,
        data4: [0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00],
    };

    pub const IID_IDIRECTINPUT8W: GUID = GUID {
        data1: 0xBF79_8031,
        data2: 0x483A,
        data3: 0x4DA2,
        data4: [0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00],
    };

    pub const GUID_SYS_MOUSE: GUID = GUID {
        data1: 0x6F1D_2B60,
        data2: 0xD5A0,
        data3: 0x11CF,
        data4: [0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00],
    };

    pub const GUID_SYS_KEYBOARD: GUID = GUID {
        data1: 0x6F1D_2B61,
        data2: 0xD5A0,
        data3: 0x11CF,
        data4: [0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00],
    };

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct DIMOUSESTATE {
        pub l_x: LONG,
        pub l_y: LONG,
        pub l_z: LONG,
        pub rgb_buttons: [BYTE; 4],
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct DIMOUSESTATE2 {
        pub l_x: LONG,
        pub l_y: LONG,
        pub l_z: LONG,
        pub rgb_buttons: [BYTE; 8],
    }

    #[repr(C)]
    #[allow(dead_code)]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct DIDEVICEOBJECTDATA {
        pub dw_ofs: DWORD,
        pub dw_data: DWORD,
        pub dw_time_stamp: DWORD,
        pub dw_sequence: DWORD,
        pub u_app_data: usize,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DIJOYSTATE {
        pub l_x: LONG,
        pub l_y: LONG,
        pub l_z: LONG,
        pub l_rx: LONG,
        pub l_ry: LONG,
        pub l_rz: LONG,
        pub rgl_slider: [LONG; 2],
        pub rgdw_pov: [DWORD; 4],
        pub rgb_buttons: [BYTE; 32],
    }

    impl Default for DIJOYSTATE {
        fn default() -> Self {
            Self {
                l_x: 32_768,
                l_y: 32_767,
                l_z: 32_768,
                l_rx: 32_768,
                l_ry: 32_767,
                l_rz: 32_768,
                rgl_slider: [0; 2],
                rgdw_pov: [0xFFFF_FFFF; 4],
                rgb_buttons: [0; 32],
            }
        }
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DIJOYSTATE2 {
        pub l_x: LONG,
        pub l_y: LONG,
        pub l_z: LONG,
        pub l_rx: LONG,
        pub l_ry: LONG,
        pub l_rz: LONG,
        pub rgl_slider: [LONG; 2],
        pub rgdw_pov: [DWORD; 4],
        pub rgb_buttons: [BYTE; 128],
        pub l_vx: LONG,
        pub l_vy: LONG,
        pub l_vz: LONG,
        pub l_vrx: LONG,
        pub l_vry: LONG,
        pub l_vrz: LONG,
        pub rgl_vslider: [LONG; 2],
        pub l_ax: LONG,
        pub l_ay: LONG,
        pub l_az: LONG,
        pub l_arx: LONG,
        pub l_ary: LONG,
        pub l_arz: LONG,
        pub rgl_aslider: [LONG; 2],
        pub l_fx: LONG,
        pub l_fy: LONG,
        pub l_fz: LONG,
        pub l_frx: LONG,
        pub l_fry: LONG,
        pub l_frz: LONG,
        pub rgl_fslider: [LONG; 2],
    }

    impl Default for DIJOYSTATE2 {
        fn default() -> Self {
            Self {
                l_x: 32_768,
                l_y: 32_767,
                l_z: 32_768,
                l_rx: 32_768,
                l_ry: 32_767,
                l_rz: 32_768,
                rgl_slider: [0; 2],
                rgdw_pov: [0xFFFF_FFFF; 4],
                rgb_buttons: [0; 128],
                l_vx: 0,
                l_vy: 0,
                l_vz: 0,
                l_vrx: 0,
                l_vry: 0,
                l_vrz: 0,
                rgl_vslider: [0; 2],
                l_ax: 0,
                l_ay: 0,
                l_az: 0,
                l_arx: 0,
                l_ary: 0,
                l_arz: 0,
                rgl_aslider: [0; 2],
                l_fx: 0,
                l_fy: 0,
                l_fz: 0,
                l_frx: 0,
                l_fry: 0,
                l_frz: 0,
                rgl_fslider: [0; 2],
            }
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> HMODULE;
        fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> *mut c_void;
        fn GetTickCount() -> DWORD;
    }

    type FnIUnknownRelease = unsafe extern "system" fn(*mut c_void) -> DWORD;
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
    type FnGetDeviceState = unsafe extern "system" fn(*mut c_void, DWORD, *mut c_void) -> HRESULT;
    type FnGetDeviceData =
        unsafe extern "system" fn(*mut c_void, DWORD, *mut c_void, *mut DWORD, DWORD) -> HRESULT;
    type FnSetCooperativeLevel = unsafe extern "system" fn(*mut c_void, HWND, DWORD) -> HRESULT;
    type FnGetDeviceInfo = unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT;
    type FnPoll = unsafe extern "system" fn(*mut c_void) -> HRESULT;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DeviceKind {
        Keyboard,
        Mouse,
        Gamepad,
    }

    #[derive(Debug, Clone, Copy)]
    struct BufferedEntry {
        ofs: DWORD,
        data: DWORD,
        timestamp: DWORD,
        seq: DWORD,
    }

    struct DInputRuntimeState {
        devices: Vec<(usize, Option<DeviceKind>)>,
        kb_events: VecDeque<BufferedEntry>,
        mouse_events: VecDeque<BufferedEntry>,
    }

    impl DInputRuntimeState {
        fn new() -> Self {
            Self {
                devices: Vec::with_capacity(16),
                kb_events: VecDeque::with_capacity(64),
                mouse_events: VecDeque::with_capacity(64),
            }
        }
    }

    const MAX_TRACKED_DEVICES: usize = 64;
    const MAX_BUFFERED_EVENTS: usize = 128;
    const MAX_VTABLE_VARIANTS: usize = 4;

    static RUNTIME: OnceLock<Mutex<DInputRuntimeState>> = OnceLock::new();
    static HOOK_INSTALL_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    static DINPUT_HOOKED: AtomicBool = AtomicBool::new(false);
    static PENDING_MOUSE_DX: AtomicI32 = AtomicI32::new(0);
    static PENDING_MOUSE_DY: AtomicI32 = AtomicI32::new(0);
    static PENDING_MOUSE_DZ: AtomicI32 = AtomicI32::new(0);
    static EVENT_SEQ: AtomicU32 = AtomicU32::new(1);

    static ORIG_DI8_CREATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

    // Up to 4 hooked COM vtable implementations per method (e.g. ANSI/Unicode/proxy wrappers).
    static TARGET_CREATE_DEVICE: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];
    static ORIG_CREATE_DEVICE: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];

    static TARGET_ACQUIRE: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];
    static ORIG_ACQUIRE: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];

    static TARGET_GET_DEVICE_STATE: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];
    static ORIG_GET_DEVICE_STATE: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];

    static TARGET_GET_DEVICE_DATA: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];
    static ORIG_GET_DEVICE_DATA: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];

    static TARGET_SET_COOP: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];
    static ORIG_SET_COOP: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];

    static TARGET_POLL: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];
    static ORIG_POLL: [AtomicPtr<c_void>; MAX_VTABLE_VARIANTS] =
        [const { AtomicPtr::new(null_mut()) }; MAX_VTABLE_VARIANTS];

    fn runtime() -> &'static Mutex<DInputRuntimeState> {
        RUNTIME.get_or_init(|| Mutex::new(DInputRuntimeState::new()))
    }

    fn install_lock() -> &'static Mutex<()> {
        HOOK_INSTALL_LOCK.get_or_init(|| Mutex::new(()))
    }

    fn next_seq() -> DWORD {
        EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
    }

    fn now_tick() -> DWORD {
        // SAFETY: `GetTickCount` has no preconditions.
        unsafe { GetTickCount() }
    }

    fn cache_device_locked(st: &mut DInputRuntimeState, addr: usize, kind: Option<DeviceKind>) {
        if let Some(existing) = st.devices.iter_mut().find(|(a, _)| *a == addr) {
            existing.1 = kind;
            return;
        }
        if st.devices.len() >= MAX_TRACKED_DEVICES {
            st.devices.remove(0);
        }
        st.devices.push((addr, kind));
    }

    fn register_device(ptr: *mut c_void, kind: Option<DeviceKind>) {
        if ptr.is_null() {
            return;
        }
        if let Ok(mut st) = runtime().lock() {
            cache_device_locked(&mut st, ptr as usize, kind);
        }
    }

    fn classify_dev_type(dw_dev_type: DWORD) -> Option<DeviceKind> {
        match dw_dev_type & 0xFF {
            DI8DEVTYPE_KEYBOARD => Some(DeviceKind::Keyboard),
            DI8DEVTYPE_MOUSE => Some(DeviceKind::Mouse),
            DI8DEVTYPE_JOYSTICK_MIN..=DI8DEVTYPE_JOYSTICK_MAX => Some(DeviceKind::Gamepad),
            _ => None,
        }
    }

    /// Queries `IDirectInputDevice8::GetDeviceInfo` (vtable slot 15) on an unseen COM device
    /// created before DLL attachment. Returns `Some(kind_opt)` if `GetDeviceInfo` succeeded.
    fn classify_device_via_com(this: *mut c_void) -> Option<Option<DeviceKind>> {
        if this.is_null() {
            return None;
        }
        // SAFETY: `this` is a live `IDirectInputDevice8{A,W}` COM interface passed into a hooked
        // device method; vtable slot 15 is `GetDeviceInfo`.
        let fn_gdi = unsafe { vtable_entry(this, VTBL_DIDEV_GET_DEVICE_INFO) };
        if fn_gdi.is_null() {
            return None;
        }
        // SAFETY: `fn_gdi` matches `IDirectInputDevice8::GetDeviceInfo`'s ABI.
        let f_gdi: FnGetDeviceInfo = unsafe { core::mem::transmute(fn_gdi) };
        // 4-byte aligned buffer covering `DIDEVICEINSTANCEW` (1100 B) and `DIDEVICEINSTANCEA`
        // (580 B); `dwSize` is at u32 index 0 and `dwDevType` at u32 index 9 (byte offset 36).
        let mut buf = [0u32; (DIDEVICEINSTANCEW_SIZE as usize) / 4];
        for sz in [DIDEVICEINSTANCEW_SIZE, DIDEVICEINSTANCEA_SIZE] {
            buf[0] = sz;
            // SAFETY: `buf` is 4-byte aligned with `sz` writable bytes (`<= 1100`) and `dwSize`
            // set to `sz` per `DIDEVICEINSTANCE{W,A}` contract.
            let hr = unsafe { f_gdi(this, buf.as_mut_ptr() as *mut c_void) };
            if hr >= 0 {
                return Some(classify_dev_type(buf[9]));
            }
        }
        None
    }

    fn lookup_or_classify_device(this: *mut c_void) -> Option<DeviceKind> {
        if this.is_null() {
            return None;
        }
        let addr = this as usize;
        if let Ok(st) = runtime().lock()
            && let Some((_, cached)) = st.devices.iter().find(|(a, _)| *a == addr)
        {
            return *cached;
        }
        // Cache ONLY when `GetDeviceInfo` succeeded (`Some(kind_opt)`), never on COM error (`None`).
        if let Some(kind_opt) = classify_device_via_com(this) {
            if let Ok(mut st) = runtime().lock() {
                cache_device_locked(&mut st, addr, kind_opt);
            }
            kind_opt
        } else {
            None
        }
    }

    fn is_virtualized_device(shm: &SharedVirtInputState, this: *mut c_void) -> bool {
        match lookup_or_classify_device(this) {
            Some(DeviceKind::Keyboard | DeviceKind::Mouse) => true,
            Some(DeviceKind::Gamepad) => shm.is_gamepad_connected(0),
            None => false,
        }
    }

    /// Maps a Win32 Virtual-Key code (`0..256`) to its DirectInput `DIK_*` scan code (`1..=255`).
    pub fn vk_to_dik(vk: u32) -> u8 {
        match vk {
            0x1B => 0x01, // VK_ESCAPE -> DIK_ESCAPE
            0x31 => 0x02, // '1'
            0x32 => 0x03, // '2'
            0x33 => 0x04, // '3'
            0x34 => 0x05, // '4'
            0x35 => 0x06, // '5'
            0x36 => 0x07, // '6'
            0x37 => 0x08, // '7'
            0x38 => 0x09, // '8'
            0x39 => 0x0A, // '9'
            0x30 => 0x0B, // '0'
            0xBD => 0x0C, // VK_OEM_MINUS
            0xBB => 0x0D, // VK_OEM_PLUS
            0x08 => 0x0E, // VK_BACK
            0x09 => 0x0F, // VK_TAB
            0x51 => 0x10, // 'Q'
            0x57 => 0x11, // 'W'
            0x45 => 0x12, // 'E'
            0x52 => 0x13, // 'R'
            0x54 => 0x14, // 'T'
            0x59 => 0x15, // 'Y'
            0x55 => 0x16, // 'U'
            0x49 => 0x17, // 'I'
            0x4F => 0x18, // 'O'
            0x50 => 0x19, // 'P'
            0xDB => 0x1A, // VK_OEM_4 '['
            0xDD => 0x1B, // VK_OEM_6 ']'
            0x0D => 0x1C, // VK_RETURN
            0xA2 => 0x1D, // VK_LCONTROL -> DIK_LCONTROL
            0x41 => 0x1E, // 'A'
            0x53 => 0x1F, // 'S'
            0x44 => 0x20, // 'D'
            0x46 => 0x21, // 'F'
            0x47 => 0x22, // 'G'
            0x48 => 0x23, // 'H'
            0x4A => 0x24, // 'J'
            0x4B => 0x25, // 'K'
            0x4C => 0x26, // 'L'
            0xBA => 0x27, // VK_OEM_1 ';'
            0xDE => 0x28, // VK_OEM_7 '\''
            0xC0 => 0x29, // VK_OEM_3 '`'
            0xA0 => 0x2A, // VK_LSHIFT -> DIK_LSHIFT
            0xDC => 0x2B, // VK_OEM_5 '\\'
            0x5A => 0x2C, // 'Z'
            0x58 => 0x2D, // 'X'
            0x43 => 0x2E, // 'C'
            0x56 => 0x2F, // 'V'
            0x42 => 0x30, // 'B'
            0x4E => 0x31, // 'N'
            0x4D => 0x32, // 'M'
            0xBC => 0x33, // VK_OEM_COMMA
            0xBE => 0x34, // VK_OEM_PERIOD
            0xBF => 0x35, // VK_OEM_2 '/'
            0xA1 => 0x36, // VK_RSHIFT -> DIK_RSHIFT
            0x6A => 0x37, // VK_MULTIPLY
            0xA4 => 0x38, // VK_LMENU -> DIK_LMENU
            0x20 => 0x39, // VK_SPACE
            0x14 => 0x3A, // VK_CAPITAL
            0x70 => 0x3B, // F1
            0x71 => 0x3C, // F2
            0x72 => 0x3D, // F3
            0x73 => 0x3E, // F4
            0x74 => 0x3F, // F5
            0x75 => 0x40, // F6
            0x76 => 0x41, // F7
            0x77 => 0x42, // F8
            0x78 => 0x43, // F9
            0x79 => 0x44, // F10
            0x90 => 0x45, // VK_NUMLOCK
            0x91 => 0x46, // VK_SCROLL
            0x67 => 0x47, // NUMPAD7
            0x68 => 0x48, // NUMPAD8
            0x69 => 0x49, // NUMPAD9
            0x6D => 0x4A, // VK_SUBTRACT
            0x64 => 0x4B, // NUMPAD4
            0x65 => 0x4C, // NUMPAD5
            0x66 => 0x4D, // NUMPAD6
            0x6B => 0x4E, // VK_ADD
            0x61 => 0x4F, // NUMPAD1
            0x62 => 0x50, // NUMPAD2
            0x63 => 0x51, // NUMPAD3
            0x60 => 0x52, // NUMPAD0
            0x6E => 0x53, // VK_DECIMAL
            0x7A => 0x57, // F11
            0x7B => 0x58, // F12
            0xA3 => 0x9D, // VK_RCONTROL -> DIK_RCONTROL
            0x6F => 0xB5, // VK_DIVIDE -> DIK_DIVIDE
            0xA5 => 0xB8, // VK_RMENU -> DIK_RMENU
            0x13 => 0xC5, // VK_PAUSE -> DIK_PAUSE
            0x24 => 0xC7, // VK_HOME -> DIK_HOME
            0x26 => 0xC8, // VK_UP -> DIK_UP
            0x21 => 0xC9, // VK_PRIOR (PageUp) -> DIK_PRIOR
            0x25 => 0xCB, // VK_LEFT -> DIK_LEFT
            0x27 => 0xCD, // VK_RIGHT -> DIK_RIGHT
            0x23 => 0xCF, // VK_END -> DIK_END
            0x28 => 0xD0, // VK_DOWN -> DIK_DOWN
            0x22 => 0xD1, // VK_NEXT (PageDown) -> DIK_NEXT
            0x2D => 0xD2, // VK_INSERT -> DIK_INSERT
            0x2E => 0xD3, // VK_DELETE -> DIK_DELETE
            0x5B => 0xDB, // VK_LWIN -> DIK_LWIN
            0x5C => 0xDC, // VK_RWIN -> DIK_RWIN
            0x5D => 0xDD, // VK_APPS -> DIK_APPS
            // Generic modifiers fall back to their left-side DIK codes
            0x10 => 0x2A, // VK_SHIFT
            0x11 => 0x1D, // VK_CONTROL
            0x12 => 0x38, // VK_MENU
            _ => 0,
        }
    }

    /// Computes a `DIK_*` code from a `(vk, scan, extended)` event tuple.
    fn dik_from_event(vk: u32, scan: i32, ext: bool) -> u8 {
        let mapped = vk_to_dik(vk);
        if mapped != 0 {
            return mapped;
        }
        let sc = (scan & 0x7F) as u8;
        if sc == 0 {
            0
        } else if ext {
            sc | 0x80
        } else {
            sc
        }
    }

    /// Records a virtual key edge for `IDirectInputDevice8::GetDeviceData` (Keyboard).
    pub(crate) fn record_key_event(vk: u32, scan: i32, ext: bool, down: bool) {
        if !DINPUT_HOOKED.load(Ordering::Relaxed) {
            return;
        }
        let dik = dik_from_event(vk, scan, ext);
        if dik == 0 {
            return;
        }
        if let Ok(mut st) = runtime().lock() {
            if st.kb_events.len() >= MAX_BUFFERED_EVENTS {
                st.kb_events.pop_front();
            }
            st.kb_events.push_back(BufferedEntry {
                ofs: dik as DWORD,
                data: if down { 0x80 } else { 0x00 },
                timestamp: now_tick(),
                seq: next_seq(),
            });
        }
    }

    /// Records relative mouse / wheel delta for `GetDeviceState` (consumed) and `GetDeviceData`.
    pub(crate) fn record_mouse_delta(dx: i32, dy: i32, dz: i32) {
        if !DINPUT_HOOKED.load(Ordering::Relaxed) {
            return;
        }
        if dx != 0 {
            PENDING_MOUSE_DX.fetch_add(dx, Ordering::AcqRel);
        }
        if dy != 0 {
            PENDING_MOUSE_DY.fetch_add(dy, Ordering::AcqRel);
        }
        if dz != 0 {
            PENDING_MOUSE_DZ.fetch_add(dz, Ordering::AcqRel);
        }
        if let Ok(mut st) = runtime().lock() {
            let ts = now_tick();
            for (ofs, val) in [(DIMOFS_X, dx), (DIMOFS_Y, dy), (DIMOFS_Z, dz)] {
                if val != 0 {
                    if st.mouse_events.len() >= MAX_BUFFERED_EVENTS {
                        st.mouse_events.pop_front();
                    }
                    st.mouse_events.push_back(BufferedEntry {
                        ofs,
                        data: val as u32,
                        timestamp: ts,
                        seq: next_seq(),
                    });
                }
            }
        }
    }

    /// Records a virtual mouse button edge for `IDirectInputDevice8::GetDeviceData` (Mouse).
    pub(crate) fn record_mouse_button(btn: i32, down: bool) {
        if !DINPUT_HOOKED.load(Ordering::Relaxed) {
            return;
        }
        let ofs = match btn {
            BTN_LEFT => DIMOFS_BUTTON0,
            BTN_RIGHT => DIMOFS_BUTTON1,
            BTN_MIDDLE => DIMOFS_BUTTON2,
            BTN_X1 => DIMOFS_BUTTON3,
            BTN_X2 => DIMOFS_BUTTON4,
            _ => return,
        };
        if let Ok(mut st) = runtime().lock() {
            if st.mouse_events.len() >= MAX_BUFFERED_EVENTS {
                st.mouse_events.pop_front();
            }
            st.mouse_events.push_back(BufferedEntry {
                ofs,
                data: if down { 0x80 } else { 0x00 },
                timestamp: now_tick(),
                seq: next_seq(),
            });
        }
    }

    /// Clears pending DirectInput relative deltas and buffered events on `release_all`/deactivate.
    pub(crate) fn reset_pending_state() {
        if !DINPUT_HOOKED.load(Ordering::Relaxed) {
            return;
        }
        PENDING_MOUSE_DX.store(0, Ordering::Release);
        PENDING_MOUSE_DY.store(0, Ordering::Release);
        PENDING_MOUSE_DZ.store(0, Ordering::Release);
        if let Ok(mut st) = runtime().lock() {
            st.kb_events.clear();
            st.mouse_events.clear();
        }
    }

    /// Fills a 256-byte DirectInput keyboard state buffer from raw `SharedVirtInputState::key_states`.
    pub(crate) fn fill_keyboard_state(shm: &SharedVirtInputState, out: &mut [u8; 256]) {
        out.fill(0);
        let lshift = (shm.key_states[VK_LSHIFT as usize].load(Ordering::Acquire) & 0x80) != 0;
        let rshift = (shm.key_states[VK_RSHIFT as usize].load(Ordering::Acquire) & 0x80) != 0;
        let lctrl = (shm.key_states[VK_LCONTROL as usize].load(Ordering::Acquire) & 0x80) != 0;
        let rctrl = (shm.key_states[VK_RCONTROL as usize].load(Ordering::Acquire) & 0x80) != 0;
        let lmenu = (shm.key_states[VK_LMENU as usize].load(Ordering::Acquire) & 0x80) != 0;
        let rmenu = (shm.key_states[VK_RMENU as usize].load(Ordering::Acquire) & 0x80) != 0;

        for vk in 0..256u32 {
            if (shm.key_states[vk as usize].load(Ordering::Acquire) & 0x80) == 0 {
                continue;
            }
            // Avoid double-lighting left modifier when only the right-side modifier was pressed.
            if vk == VK_SHIFT as u32 && (lshift || rshift) {
                continue;
            }
            if vk == VK_CONTROL as u32 && (lctrl || rctrl) {
                continue;
            }
            if vk == VK_MENU as u32 && (lmenu || rmenu) {
                continue;
            }
            let dik = vk_to_dik(vk);
            if dik != 0 {
                out[dik as usize] = 0x80;
            }
        }
    }

    /// Builds a `DIMOUSESTATE2` snapshot by consuming pending `(dx, dy, dz)` and reading SHM buttons.
    pub(crate) fn build_mouse_state2(shm: &SharedVirtInputState) -> DIMOUSESTATE2 {
        let mut st = DIMOUSESTATE2 {
            l_x: PENDING_MOUSE_DX.swap(0, Ordering::AcqRel),
            l_y: PENDING_MOUSE_DY.swap(0, Ordering::AcqRel),
            l_z: PENDING_MOUSE_DZ.swap(0, Ordering::AcqRel),
            rgb_buttons: [0; 8],
        };
        if (shm.read_key_state(VK_LBUTTON) & 0x80) != 0 {
            st.rgb_buttons[0] = 0x80;
        }
        if (shm.read_key_state(VK_RBUTTON) & 0x80) != 0 {
            st.rgb_buttons[1] = 0x80;
        }
        if (shm.read_key_state(VK_MBUTTON) & 0x80) != 0 {
            st.rgb_buttons[2] = 0x80;
        }
        if (shm.read_key_state(VK_XBUTTON1) & 0x80) != 0 {
            st.rgb_buttons[3] = 0x80;
        }
        if (shm.read_key_state(VK_XBUTTON2) & 0x80) != 0 {
            st.rgb_buttons[4] = 0x80;
        }
        st
    }

    fn dpad_to_pov(buttons: u16) -> DWORD {
        let up = (buttons & GAMEPAD_BTN_DPAD_UP) != 0;
        let down = (buttons & GAMEPAD_BTN_DPAD_DOWN) != 0;
        let left = (buttons & GAMEPAD_BTN_DPAD_LEFT) != 0;
        let right = (buttons & GAMEPAD_BTN_DPAD_RIGHT) != 0;
        match (up, right, down, left) {
            (true, false, false, false) => 0,
            (true, true, false, false) => 4_500,
            (false, true, false, false) => 9_000,
            (false, true, true, false) => 13_500,
            (false, false, true, false) => 18_000,
            (false, false, true, true) => 22_500,
            (false, false, false, true) => 27_000,
            (true, false, false, true) => 31_500,
            _ => 0xFFFF_FFFF,
        }
    }

    /// Maps an XInput [`GamepadState`] into DirectInput [`DIJOYSTATE`].
    pub(crate) fn map_gamepad_to_joystate(gs: GamepadState) -> DIJOYSTATE {
        let mut js = DIJOYSTATE {
            l_x: (gs.thumb_lx as i32) + 32_768,
            l_y: (-(gs.thumb_ly as i32)) + 32_767,
            l_z: 32_768 + ((gs.left_trigger as i32 - gs.right_trigger as i32) * 128),
            l_rx: (gs.thumb_rx as i32) + 32_768,
            l_ry: (-(gs.thumb_ry as i32)) + 32_767,
            l_rz: 32_768,
            rgl_slider: [0; 2],
            rgdw_pov: [
                dpad_to_pov(gs.buttons),
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
            ],
            rgb_buttons: [0; 32],
        };
        let mapping = [
            GAMEPAD_BTN_A,
            GAMEPAD_BTN_B,
            GAMEPAD_BTN_X,
            GAMEPAD_BTN_Y,
            GAMEPAD_BTN_LEFT_SHOULDER,
            GAMEPAD_BTN_RIGHT_SHOULDER,
            GAMEPAD_BTN_BACK,
            GAMEPAD_BTN_START,
            GAMEPAD_BTN_LEFT_THUMB,
            GAMEPAD_BTN_RIGHT_THUMB,
            GAMEPAD_BTN_GUIDE,
        ];
        for (i, mask) in mapping.iter().enumerate() {
            if (gs.buttons & *mask) != 0 {
                js.rgb_buttons[i] = 0x80;
            }
        }
        js
    }

    fn resolve_kind_for_state(this: *mut c_void, cb_data: DWORD) -> Option<DeviceKind> {
        if let Some(kind) = lookup_or_classify_device(this) {
            return Some(kind);
        }
        // Only fall back to buffer-size inference if `this` is null (tests); real COM devices
        // already classified via `GetDeviceInfo` (slot 15) above must not be mis-spoofed.
        if this.is_null() {
            match cb_data as usize {
                256 => Some(DeviceKind::Keyboard),
                16 | 20 => Some(DeviceKind::Mouse),
                80 | 272 => Some(DeviceKind::Gamepad),
                _ => None,
            }
        } else {
            None
        }
    }

    /// Determines the device classification for a newly created `IDirectInputDevice8`:
    /// fast-paths `GUID_SYS_KEYBOARD` / `GUID_SYS_MOUSE`, and queries `GetDeviceInfo` for
    /// all other instance GUIDs so enumerated keyboards, mice, or non-gamepad HIDs are never
    /// misclassified as `Gamepad`. Returns `None` on transient COM error (leaving uncached).
    fn classify_created_device(rguid: *const GUID, dev: *mut c_void) -> Option<Option<DeviceKind>> {
        if !rguid.is_null() {
            // SAFETY: `rguid` was validated non-null and points to a `GUID`.
            let g = unsafe { *rguid };
            if g == GUID_SYS_KEYBOARD {
                return Some(Some(DeviceKind::Keyboard));
            }
            if g == GUID_SYS_MOUSE {
                return Some(Some(DeviceKind::Mouse));
            }
        }
        classify_device_via_com(dev)
    }

    fn handle_create_device(
        slot: usize,
        this: *mut c_void,
        rguid: *const GUID,
        lplp_dev: *mut *mut c_void,
        punk_outer: *mut c_void,
    ) -> HRESULT {
        let orig = ORIG_CREATE_DEVICE[slot].load(Ordering::Acquire);
        if orig.is_null() {
            return E_POINTER;
        }
        // SAFETY: `orig` is the MinHook trampoline matching `IDirectInput8::CreateDevice`'s ABI.
        let f: FnCreateDevice = unsafe { core::mem::transmute(orig) };
        // SAFETY: Forwarding original COM arguments unchanged.
        let hr = unsafe { f(this, rguid, lplp_dev, punk_outer) };
        if hr >= 0 && !lplp_dev.is_null() {
            // SAFETY: Successful `CreateDevice` wrote a valid COM pointer into `*lplp_dev`.
            let dev = unsafe { *lplp_dev };
            if !dev.is_null() {
                if let Some(kind_opt) = classify_created_device(rguid, dev) {
                    register_device(dev, kind_opt);
                }
                hook_device_vtable(dev);
            }
        }
        hr
    }

    fn handle_acquire(slot: usize, this: *mut c_void) -> HRESULT {
        if let Some(shm) = active_shm_for_ext()
            && is_virtualized_device(&shm, this)
        {
            return DI_OK;
        }
        let orig = ORIG_ACQUIRE[slot].load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `IDirectInputDevice8::Acquire`.
            let f: FnAcquire = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding COM `this` pointer unchanged.
            return unsafe { f(this) };
        }
        DI_OK
    }

    fn handle_poll(slot: usize, this: *mut c_void) -> HRESULT {
        if let Some(shm) = active_shm_for_ext()
            && is_virtualized_device(&shm, this)
        {
            return DI_OK;
        }
        let orig = ORIG_POLL[slot].load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `IDirectInputDevice8::Poll`.
            let f: FnPoll = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding COM `this` pointer unchanged.
            return unsafe { f(this) };
        }
        DI_OK
    }

    fn handle_set_coop(slot: usize, this: *mut c_void, hwnd: HWND, dw_flags: DWORD) -> HRESULT {
        let should_virtualize = active_shm_for_ext()
            .is_some_and(|shm| this.is_null() || is_virtualized_device(&shm, this));
        let eff_flags = if should_virtualize {
            (dw_flags & !(DISCL_EXCLUSIVE | DISCL_FOREGROUND | DISCL_NOWINKEY))
                | DISCL_NONEXCLUSIVE
                | DISCL_BACKGROUND
        } else {
            dw_flags
        };
        let orig = ORIG_SET_COOP[slot].load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `SetCooperativeLevel`.
            let f: FnSetCooperativeLevel = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding arguments with adjusted flags.
            let hr = unsafe { f(this, hwnd, eff_flags) };
            if hr < 0 && should_virtualize {
                return DI_OK;
            }
            return hr;
        }
        DI_OK
    }

    fn handle_get_device_state(
        slot: usize,
        this: *mut c_void,
        cb_data: DWORD,
        lpv_data: *mut c_void,
    ) -> HRESULT {
        if let Some(shm) = active_shm_for_ext()
            && let Some(kind) = resolve_kind_for_state(this, cb_data)
        {
            if lpv_data.is_null() {
                return E_POINTER;
            }
            match kind {
                DeviceKind::Keyboard if cb_data as usize == 256 => {
                    let mut buf = [0u8; 256];
                    fill_keyboard_state(&shm, &mut buf);
                    // SAFETY: Caller passed a writable 256-byte buffer per `cb_data == 256`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(buf.as_ptr(), lpv_data as *mut u8, 256);
                    }
                    return DI_OK;
                }
                DeviceKind::Mouse if cb_data as usize == core::mem::size_of::<DIMOUSESTATE>() => {
                    let ms2 = build_mouse_state2(&shm);
                    let ms = DIMOUSESTATE {
                        l_x: ms2.l_x,
                        l_y: ms2.l_y,
                        l_z: ms2.l_z,
                        rgb_buttons: [
                            ms2.rgb_buttons[0],
                            ms2.rgb_buttons[1],
                            ms2.rgb_buttons[2],
                            ms2.rgb_buttons[3],
                        ],
                    };
                    // SAFETY: Caller passed a writable `DIMOUSESTATE` buffer (`cb_data == 16`).
                    unsafe {
                        core::ptr::write_unaligned(lpv_data as *mut DIMOUSESTATE, ms);
                    }
                    return DI_OK;
                }
                DeviceKind::Mouse if cb_data as usize == core::mem::size_of::<DIMOUSESTATE2>() => {
                    let ms2 = build_mouse_state2(&shm);
                    // SAFETY: Caller passed a writable `DIMOUSESTATE2` buffer (`cb_data == 20`).
                    unsafe {
                        core::ptr::write_unaligned(lpv_data as *mut DIMOUSESTATE2, ms2);
                    }
                    return DI_OK;
                }
                DeviceKind::Gamepad => {
                    if let Some((_, gs)) = shm.read_gamepad_state(0) {
                        let js = map_gamepad_to_joystate(gs);
                        if cb_data as usize == core::mem::size_of::<DIJOYSTATE>() {
                            // SAFETY: Caller passed a writable `DIJOYSTATE` buffer (`cb_data == 80`).
                            unsafe {
                                core::ptr::write_unaligned(lpv_data as *mut DIJOYSTATE, js);
                            }
                            return DI_OK;
                        } else if cb_data as usize == core::mem::size_of::<DIJOYSTATE2>() {
                            let mut js2 = DIJOYSTATE2 {
                                l_x: js.l_x,
                                l_y: js.l_y,
                                l_z: js.l_z,
                                l_rx: js.l_rx,
                                l_ry: js.l_ry,
                                l_rz: js.l_rz,
                                rgl_slider: js.rgl_slider,
                                rgdw_pov: js.rgdw_pov,
                                ..DIJOYSTATE2::default()
                            };
                            js2.rgb_buttons[..32].copy_from_slice(&js.rgb_buttons);
                            // SAFETY: Caller passed a writable `DIJOYSTATE2` buffer (`cb_data == 272`).
                            unsafe {
                                core::ptr::write_unaligned(lpv_data as *mut DIJOYSTATE2, js2);
                            }
                            return DI_OK;
                        }
                    }
                }
                _ => {}
            }
        }
        let orig = ORIG_GET_DEVICE_STATE[slot].load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetDeviceState`.
            let f: FnGetDeviceState = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original arguments unchanged.
            return unsafe { f(this, cb_data, lpv_data) };
        }
        DIERR_INVALIDPARAM
    }

    fn handle_get_device_data(
        slot: usize,
        this: *mut c_void,
        cb_object_data: DWORD,
        rgdod: *mut c_void,
        pdw_in_out: *mut DWORD,
        dw_flags: DWORD,
    ) -> HRESULT {
        if active_shm_for_ext().is_some() && !this.is_null() {
            let addr = this as usize;
            let mut classified_now: Option<Option<DeviceKind>> = None;
            // Steady state acquires `runtime()` ONCE for both device lookup and queue drain.
            loop {
                let Ok(mut st) = runtime().lock() else {
                    if !pdw_in_out.is_null() {
                        // SAFETY: Writing zero count into caller-owned `pdw_in_out`.
                        unsafe { *pdw_in_out = 0 };
                    }
                    return DI_OK;
                };
                let kind = if let Some((_, cached)) = st.devices.iter().find(|(a, _)| *a == addr) {
                    *cached
                } else if let Some(found) = classified_now {
                    cache_device_locked(&mut st, addr, found);
                    found
                } else {
                    drop(st);
                    match classify_device_via_com(this) {
                        Some(found) => {
                            classified_now = Some(found);
                            continue;
                        }
                        None => break,
                    }
                };

                let queue = match kind {
                    Some(DeviceKind::Keyboard) => &mut st.kb_events,
                    Some(DeviceKind::Mouse) => &mut st.mouse_events,
                    _ => break,
                };

                if pdw_in_out.is_null() {
                    return E_POINTER;
                }
                let stride = cb_object_data as usize;
                if stride < 16 {
                    return DIERR_INVALIDPARAM;
                }
                // SAFETY: `pdw_in_out` was null-checked and is valid per Win32 contract.
                let requested = unsafe { *pdw_in_out };
                let peek = (dw_flags & DIGDD_PEEK) != 0;

                // DirectInput flush idiom: rgdod == NULL && *pdwInOut == INFINITE
                if rgdod.is_null() {
                    let avail = queue.len() as DWORD;
                    let count = if requested == INFINITE {
                        avail
                    } else {
                        avail.min(requested)
                    };
                    if !peek {
                        for _ in 0..count {
                            queue.pop_front();
                        }
                    }
                    // SAFETY: `pdw_in_out` is valid and writable.
                    unsafe { *pdw_in_out = count };
                    return DI_OK;
                }

                let count = (queue.len() as DWORD).min(requested) as usize;
                for i in 0..count {
                    let entry = if peek {
                        queue[i]
                    } else {
                        queue.pop_front().expect("checked queue length")
                    };
                    // SAFETY: `rgdod` holds at least `requested` entries of `stride` bytes (`stride >= 16`).
                    unsafe {
                        let dst = (rgdod as *mut u8).add(i * stride);
                        core::ptr::write_bytes(dst, 0, stride);
                        core::ptr::write_unaligned(dst.add(0) as *mut DWORD, entry.ofs);
                        core::ptr::write_unaligned(dst.add(4) as *mut DWORD, entry.data);
                        core::ptr::write_unaligned(dst.add(8) as *mut DWORD, entry.timestamp);
                        core::ptr::write_unaligned(dst.add(12) as *mut DWORD, entry.seq);
                    }
                }
                // SAFETY: `pdw_in_out` is valid and writable.
                unsafe { *pdw_in_out = count as DWORD };
                return DI_OK;
            }
        }
        let orig = ORIG_GET_DEVICE_DATA[slot].load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `GetDeviceData`.
            let f: FnGetDeviceData = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original arguments unchanged.
            return unsafe { f(this, cb_object_data, rgdod, pdw_in_out, dw_flags) };
        }
        DIERR_INVALIDPARAM
    }

    macro_rules! define_dinput_slot_detours {
        ($idx:expr, $cd:ident, $acq:ident, $gds:ident, $gdd:ident, $scl:ident, $poll:ident) => {
            unsafe extern "system" fn $cd(
                this: *mut c_void,
                rguid: *const GUID,
                lplp_dev: *mut *mut c_void,
                punk_outer: *mut c_void,
            ) -> HRESULT {
                handle_create_device($idx, this, rguid, lplp_dev, punk_outer)
            }
            unsafe extern "system" fn $acq(this: *mut c_void) -> HRESULT {
                handle_acquire($idx, this)
            }
            unsafe extern "system" fn $gds(
                this: *mut c_void,
                cb_data: DWORD,
                lpv_data: *mut c_void,
            ) -> HRESULT {
                handle_get_device_state($idx, this, cb_data, lpv_data)
            }
            unsafe extern "system" fn $gdd(
                this: *mut c_void,
                cb_object_data: DWORD,
                rgdod: *mut c_void,
                pdw_in_out: *mut DWORD,
                dw_flags: DWORD,
            ) -> HRESULT {
                handle_get_device_data($idx, this, cb_object_data, rgdod, pdw_in_out, dw_flags)
            }
            unsafe extern "system" fn $scl(
                this: *mut c_void,
                hwnd: HWND,
                dw_flags: DWORD,
            ) -> HRESULT {
                handle_set_coop($idx, this, hwnd, dw_flags)
            }
            unsafe extern "system" fn $poll(this: *mut c_void) -> HRESULT {
                handle_poll($idx, this)
            }
        };
    }

    define_dinput_slot_detours!(0, cd_0, acq_0, gds_0, gdd_0, scl_0, poll_0);
    define_dinput_slot_detours!(1, cd_1, acq_1, gds_1, gdd_1, scl_1, poll_1);
    define_dinput_slot_detours!(2, cd_2, acq_2, gds_2, gdd_2, scl_2, poll_2);
    define_dinput_slot_detours!(3, cd_3, acq_3, gds_3, gdd_3, scl_3, poll_3);

    fn install_vtable_slot_hook(
        target: *mut c_void,
        targets: &[AtomicPtr<c_void>; MAX_VTABLE_VARIANTS],
        origs: &[AtomicPtr<c_void>; MAX_VTABLE_VARIANTS],
        detours: [*mut c_void; MAX_VTABLE_VARIANTS],
    ) -> bool {
        if target.is_null() {
            return false;
        }
        let Ok(_guard) = install_lock().lock() else {
            return false;
        };
        for slot in 0..MAX_VTABLE_VARIANTS {
            let existing = targets[slot].load(Ordering::Acquire);
            if existing == target {
                return true;
            }
            if existing.is_null() {
                // SAFETY: Installing MinHook detour on valid COM vtable method address.
                let ok = unsafe {
                    match MinHook::create_hook(target, detours[slot]) {
                        Ok(trampoline) => {
                            origs[slot].store(trampoline, Ordering::Release);
                            if MinHook::enable_hook(target).is_ok() {
                                targets[slot].store(target, Ordering::Release);
                                true
                            } else {
                                origs[slot].store(null_mut(), Ordering::Release);
                                false
                            }
                        }
                        Err(_) => false,
                    }
                };
                return ok;
            }
        }
        false
    }

    /// Reads method pointer at `index` from a COM object's vtable (`*(void***)com_obj`).
    ///
    /// # Safety
    /// `com_obj` must be a valid COM interface pointer whose vtable has at least `index + 1` entries.
    unsafe fn vtable_entry(com_obj: *mut c_void, index: usize) -> *mut c_void {
        if com_obj.is_null() {
            return null_mut();
        }
        // SAFETY: First word of every COM object is its vtable pointer.
        let vtbl = unsafe { *(com_obj as *const *const *mut c_void) };
        if vtbl.is_null() {
            return null_mut();
        }
        // SAFETY: Caller guarantees `index` is within the interface's COM vtable.
        unsafe { *vtbl.add(index) }
    }

    fn hook_di8_vtable(di_obj: *mut c_void) {
        // SAFETY: `di_obj` is a live `IDirectInput8{A,W}` COM interface pointer.
        let fn_cd = unsafe { vtable_entry(di_obj, VTBL_DI8_CREATE_DEVICE) };
        let detours: [*mut c_void; MAX_VTABLE_VARIANTS] = [
            cd_0 as *const () as *mut c_void,
            cd_1 as *const () as *mut c_void,
            cd_2 as *const () as *mut c_void,
            cd_3 as *const () as *mut c_void,
        ];
        install_vtable_slot_hook(fn_cd, &TARGET_CREATE_DEVICE, &ORIG_CREATE_DEVICE, detours);
    }

    fn hook_device_vtable(dev_obj: *mut c_void) {
        // SAFETY: `dev_obj` is a live `IDirectInputDevice8{A,W}` COM interface pointer.
        let (fn_acq, fn_gds, fn_gdd, fn_scl, fn_poll) = unsafe {
            (
                vtable_entry(dev_obj, VTBL_DIDEV_ACQUIRE),
                vtable_entry(dev_obj, VTBL_DIDEV_GET_DEVICE_STATE),
                vtable_entry(dev_obj, VTBL_DIDEV_GET_DEVICE_DATA),
                vtable_entry(dev_obj, VTBL_DIDEV_SET_COOP_LEVEL),
                vtable_entry(dev_obj, VTBL_DIDEV_POLL),
            )
        };
        install_vtable_slot_hook(
            fn_acq,
            &TARGET_ACQUIRE,
            &ORIG_ACQUIRE,
            [
                acq_0 as *const () as *mut c_void,
                acq_1 as *const () as *mut c_void,
                acq_2 as *const () as *mut c_void,
                acq_3 as *const () as *mut c_void,
            ],
        );
        install_vtable_slot_hook(
            fn_gds,
            &TARGET_GET_DEVICE_STATE,
            &ORIG_GET_DEVICE_STATE,
            [
                gds_0 as *const () as *mut c_void,
                gds_1 as *const () as *mut c_void,
                gds_2 as *const () as *mut c_void,
                gds_3 as *const () as *mut c_void,
            ],
        );
        install_vtable_slot_hook(
            fn_gdd,
            &TARGET_GET_DEVICE_DATA,
            &ORIG_GET_DEVICE_DATA,
            [
                gdd_0 as *const () as *mut c_void,
                gdd_1 as *const () as *mut c_void,
                gdd_2 as *const () as *mut c_void,
                gdd_3 as *const () as *mut c_void,
            ],
        );
        install_vtable_slot_hook(
            fn_scl,
            &TARGET_SET_COOP,
            &ORIG_SET_COOP,
            [
                scl_0 as *const () as *mut c_void,
                scl_1 as *const () as *mut c_void,
                scl_2 as *const () as *mut c_void,
                scl_3 as *const () as *mut c_void,
            ],
        );
        install_vtable_slot_hook(
            fn_poll,
            &TARGET_POLL,
            &ORIG_POLL,
            [
                poll_0 as *const () as *mut c_void,
                poll_1 as *const () as *mut c_void,
                poll_2 as *const () as *mut c_void,
                poll_3 as *const () as *mut c_void,
            ],
        );
    }

    unsafe extern "system" fn detour_direct_input_8_create(
        hinst: HINSTANCE,
        dw_version: DWORD,
        riidltf: *const GUID,
        ppv_out: *mut *mut c_void,
        punk_outer: *mut c_void,
    ) -> HRESULT {
        let orig = ORIG_DI8_CREATE.load(Ordering::Acquire);
        if orig.is_null() {
            return E_POINTER;
        }
        // SAFETY: `orig` is the MinHook trampoline matching `DirectInput8Create`'s ABI.
        let f: FnDirectInput8Create = unsafe { core::mem::transmute(orig) };
        // SAFETY: Forwarding original arguments unchanged.
        let hr = unsafe { f(hinst, dw_version, riidltf, ppv_out, punk_outer) };
        if hr >= 0 && !ppv_out.is_null() {
            // SAFETY: Successful `DirectInput8Create` wrote a valid `IDirectInput8*` to `*ppv_out`.
            let di = unsafe { *ppv_out };
            if !di.is_null() {
                hook_di8_vtable(di);
            }
        }
        hr
    }

    /// Probes a temporary `IDirectInput8` + `GUID_SysKeyboard` device via raw `DirectInput8Create`
    /// to pre-hook vtables for targets that created devices prior to DLL attachment.
    fn probe_and_hook_existing_vtables(raw_create: *mut c_void) {
        if raw_create.is_null() {
            return;
        }
        // SAFETY: `GetModuleHandleW(null)` returns current executable `HINSTANCE`.
        let hinst = unsafe { GetModuleHandleW(null()) };
        // SAFETY: `raw_create` is the `DirectInput8Create` export of `dinput8.dll`.
        let f_create: FnDirectInput8Create = unsafe { core::mem::transmute(raw_create) };

        for iid in [&IID_IDIRECTINPUT8W, &IID_IDIRECTINPUT8A] {
            let mut di_obj: *mut c_void = null_mut();
            // SAFETY: Calling `DirectInput8Create` with valid stack pointers.
            let hr = unsafe { f_create(hinst, DIRECTINPUT_VERSION, iid, &mut di_obj, null_mut()) };
            if hr < 0 || di_obj.is_null() {
                continue;
            }
            // Capture raw CreateDevice and Release pointers before hooking so temp probe never triggers detours.
            // SAFETY: `di_obj` is a valid `IDirectInput8` interface returned by `DirectInput8Create`.
            let raw_cd = unsafe { vtable_entry(di_obj, VTBL_DI8_CREATE_DEVICE) };
            // SAFETY: `di_obj` inherits `IUnknown`.
            let raw_di_rel = unsafe { vtable_entry(di_obj, VTBL_IUNKNOWN_RELEASE) };

            let mut dev_obj: *mut c_void = null_mut();
            if !raw_cd.is_null() {
                // SAFETY: `raw_cd` matches `IDirectInput8::CreateDevice` ABI.
                let f_cd: FnCreateDevice = unsafe { core::mem::transmute(raw_cd) };
                // SAFETY: Creating temporary keyboard device solely to read COM vtable method addresses.
                let hr_dev = unsafe { f_cd(di_obj, &GUID_SYS_KEYBOARD, &mut dev_obj, null_mut()) };
                if hr_dev >= 0 && !dev_obj.is_null() {
                    // Capture device Release before hooking device vtable.
                    // SAFETY: `dev_obj` is a valid `IDirectInputDevice8` COM interface.
                    let raw_dev_rel = unsafe { vtable_entry(dev_obj, VTBL_IUNKNOWN_RELEASE) };
                    hook_device_vtable(dev_obj);
                    if !raw_dev_rel.is_null() {
                        // SAFETY: Releasing temporary probe device.
                        let f_rel: FnIUnknownRelease = unsafe { core::mem::transmute(raw_dev_rel) };
                        // SAFETY: Balanced COM `Release`.
                        unsafe { f_rel(dev_obj) };
                    }
                }
            }

            hook_di8_vtable(di_obj);
            if !raw_di_rel.is_null() {
                // SAFETY: Releasing temporary `IDirectInput8` probe instance.
                let f_rel: FnIUnknownRelease = unsafe { core::mem::transmute(raw_di_rel) };
                // SAFETY: Balanced COM `Release`.
                unsafe { f_rel(di_obj) };
            }
        }
    }

    /// Scans for an already-loaded `dinput8.dll` and hooks `DirectInput8Create` + COM vtables.
    ///
    /// Never force-loads `dinput8.dll`. Returns `true` if `dinput8.dll` is hooked.
    pub(crate) fn scan_and_hook_loaded_dinput() -> bool {
        if DINPUT_HOOKED.load(Ordering::Acquire) {
            return true;
        }
        let wide: [u16; 12] = [
            b'd' as u16,
            b'i' as u16,
            b'n' as u16,
            b'p' as u16,
            b'u' as u16,
            b't' as u16,
            b'8' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        // SAFETY: `wide` is NUL-terminated UTF-16; `GetModuleHandleW` never loads a module.
        let hmod = unsafe { GetModuleHandleW(wide.as_ptr()) };
        if hmod == 0 {
            return false;
        }
        // SAFETY: Querying standard export `DirectInput8Create` from loaded `dinput8.dll`.
        let p_create = unsafe { GetProcAddress(hmod, c"DirectInput8Create".as_ptr().cast()) };
        if p_create.is_null() {
            return false;
        }

        // First probe vtables using the unhooked raw pointer so already-created devices work too.
        probe_and_hook_existing_vtables(p_create);

        // Hook `DirectInput8Create` itself for any future instances.
        let hooked_create = {
            let Ok(_guard) = install_lock().lock() else {
                return false;
            };
            if ORIG_DI8_CREATE.load(Ordering::Acquire).is_null() {
                // SAFETY: Installing MinHook detour on `DirectInput8Create`.
                unsafe {
                    match MinHook::create_hook(
                        p_create,
                        detour_direct_input_8_create as *const () as *mut c_void,
                    ) {
                        Ok(trampoline) => {
                            ORIG_DI8_CREATE.store(trampoline, Ordering::Release);
                            if MinHook::enable_hook(p_create).is_ok() {
                                true
                            } else {
                                ORIG_DI8_CREATE.store(null_mut(), Ordering::Release);
                                false
                            }
                        }
                        Err(_) => false,
                    }
                }
            } else {
                true
            }
        };

        if hooked_create {
            DINPUT_HOOKED.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::win_hook::test_helpers::ScopedTestShm;
        use core::mem::{MaybeUninit, size_of};

        struct ScopedDInputHooked(bool);
        impl ScopedDInputHooked {
            fn enable() -> Self {
                let prev = DINPUT_HOOKED.swap(true, Ordering::AcqRel);
                Self(prev)
            }
        }
        impl Drop for ScopedDInputHooked {
            fn drop(&mut self) {
                DINPUT_HOOKED.store(self.0, Ordering::Release);
            }
        }

        #[repr(C)]
        struct FakeComDevice {
            vtbl: *const [*mut c_void; 16],
            dev_type: DWORD,
            gdi_calls: AtomicU32,
        }

        unsafe extern "system" fn fake_get_device_info(
            this: *mut c_void,
            pdidi: *mut c_void,
        ) -> HRESULT {
            // SAFETY: `this` is a `FakeComDevice` created by our unit test.
            let dev = unsafe { &*(this as *const FakeComDevice) };
            dev.gdi_calls.fetch_add(1, Ordering::Relaxed);
            // SAFETY: Caller passes a 4-byte-aligned `DIDEVICEINSTANCEW` buffer with `dwSize` at [0].
            let words = unsafe { core::slice::from_raw_parts_mut(pdidi as *mut u32, 10) };
            if words[0] != DIDEVICEINSTANCEW_SIZE {
                return DIERR_INVALIDPARAM;
            }
            words[9] = dev.dev_type;
            DI_OK
        }

        #[test]
        fn dinput_struct_sizes_and_vk_to_dik_and_gamepad_mapping() {
            assert_eq!(size_of::<DIMOUSESTATE>(), 16);
            assert_eq!(size_of::<DIMOUSESTATE2>(), 20);
            assert_eq!(size_of::<DIJOYSTATE>(), 80);
            assert_eq!(size_of::<DIJOYSTATE2>(), 272);
            #[cfg(target_pointer_width = "64")]
            assert_eq!(size_of::<DIDEVICEOBJECTDATA>(), 24);
            #[cfg(target_pointer_width = "32")]
            assert_eq!(size_of::<DIDEVICEOBJECTDATA>(), 20);

            assert_eq!(vk_to_dik(0x57), 0x11); // W -> DIK_W
            assert_eq!(vk_to_dik(0xA0), 0x2A); // LSHIFT -> DIK_LSHIFT
            assert_eq!(vk_to_dik(0xA1), 0x36); // RSHIFT -> DIK_RSHIFT
            assert_eq!(vk_to_dik(0xA3), 0x9D); // RCONTROL -> DIK_RCONTROL
            assert_eq!(vk_to_dik(0xA5), 0xB8); // RMENU -> DIK_RMENU
            assert_eq!(vk_to_dik(0x26), 0xC8); // UP -> DIK_UP

            // Verify keyboard fill distinguishes RSHIFT without lighting LSHIFT
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: `SharedVirtInputState` consists solely of `#[repr(C)]` atomics and integers.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(1, 0, 1);
            let _shm_guard = ScopedTestShm::install(shm);
            shm.set_key_down(VK_SHIFT as usize, true);
            shm.set_key_down(VK_RSHIFT as usize, true);
            shm.set_key_down(0x41, true); // 'A'
            let mut kb = [0u8; 256];
            fill_keyboard_state(shm, &mut kb);
            assert_eq!(kb[0x1E], 0x80); // DIK_A
            assert_eq!(kb[0x36], 0x80); // DIK_RSHIFT
            assert_eq!(kb[0x2A], 0x00); // DIK_LSHIFT must stay 0

            // Verify record_* is a fast no-op when DINPUT_HOOKED == false
            DINPUT_HOOKED.store(false, Ordering::Release);
            PENDING_MOUSE_DX.store(0, Ordering::Release);
            record_mouse_delta(99, 99, 120);
            assert_eq!(PENDING_MOUSE_DX.load(Ordering::Acquire), 0);

            // Verify mouse delta accumulation & consume-on-read when hooked
            let _hooked = ScopedDInputHooked::enable();
            reset_pending_state();
            shm.set_key_down(VK_LBUTTON as usize, true);
            shm.set_key_down(VK_XBUTTON2 as usize, true);
            record_mouse_delta(15, -9, 120);
            record_mouse_delta(5, 4, 0);
            let ms = build_mouse_state2(shm);
            assert_eq!((ms.l_x, ms.l_y, ms.l_z), (20, -5, 120));
            assert_eq!(ms.rgb_buttons[0], 0x80);
            assert_eq!(ms.rgb_buttons[4], 0x80);
            let ms_after = build_mouse_state2(shm);
            assert_eq!((ms_after.l_x, ms_after.l_y, ms_after.l_z), (0, 0, 0));

            // Verify gamepad -> DIJOYSTATE mapping
            let js = map_gamepad_to_joystate(GamepadState {
                buttons: GAMEPAD_BTN_A | GAMEPAD_BTN_DPAD_RIGHT | GAMEPAD_BTN_DPAD_UP,
                left_trigger: 255,
                right_trigger: 0,
                thumb_lx: 32_767,
                thumb_ly: 32_767,
                thumb_rx: -32_768,
                thumb_ry: -32_768,
            });
            assert_eq!(js.rgdw_pov[0], 4_500); // Up-Right
            assert_eq!(js.rgb_buttons[0], 0x80); // A
            assert_eq!(js.l_x, 65_535);
            assert_eq!(js.l_y, 0); // Up
            assert_eq!(js.l_rx, 0);
            assert_eq!(js.l_ry, 65_535); // Down
        }

        #[test]
        fn get_device_data_classifies_preexisting_device_once_and_drains_single_lock() {
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where all-zero is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x8888, 0, 0);
            shm.active.store(1, Ordering::Release);
            let _shm_guard = ScopedTestShm::install(shm);
            let _hooked = ScopedDInputHooked::enable();
            reset_pending_state();

            let mut vtbl = [null_mut(); 16];
            vtbl[VTBL_DIDEV_GET_DEVICE_INFO] = fake_get_device_info as *const () as *mut c_void;

            let mut kb_dev = FakeComDevice {
                vtbl: &vtbl,
                dev_type: DI8DEVTYPE_KEYBOARD,
                gdi_calls: AtomicU32::new(0),
            };
            let mut other_dev = FakeComDevice {
                vtbl: &vtbl,
                dev_type: 0x11, // DI8DEVTYPE_DEVICE (non-virtualized)
                gdi_calls: AtomicU32::new(0),
            };
            let kb_ptr = (&mut kb_dev as *mut FakeComDevice) as *mut c_void;
            let other_ptr = (&mut other_dev as *mut FakeComDevice) as *mut c_void;

            // Record two keyboard events ('W' down, 'W' up)
            record_key_event(0x57, 0x11, false, true);
            record_key_event(0x57, 0x11, false, false);

            // First GetDeviceData on an UNREGISTERED pre-existing keyboard classifies via slot 15
            let mut out = [DIDEVICEOBJECTDATA::default(); 4];
            let mut count: DWORD = 4;
            let hr_peek = handle_get_device_data(
                0,
                kb_ptr,
                size_of::<DIDEVICEOBJECTDATA>() as DWORD,
                out.as_mut_ptr() as *mut c_void,
                &mut count,
                DIGDD_PEEK,
            );
            assert_eq!(hr_peek, DI_OK);
            assert_eq!(count, 2);
            assert_eq!((out[0].dw_ofs, out[0].dw_data), (0x11, 0x80));
            assert_eq!((out[1].dw_ofs, out[1].dw_data), (0x11, 0x00));
            assert_eq!(kb_dev.gdi_calls.load(Ordering::Relaxed), 1);

            // Second call uses cached classification (0 extra GetDeviceInfo calls) and drains queue
            count = 4;
            let hr_drain = handle_get_device_data(
                0,
                kb_ptr,
                size_of::<DIDEVICEOBJECTDATA>() as DWORD,
                out.as_mut_ptr() as *mut c_void,
                &mut count,
                0,
            );
            assert_eq!(hr_drain, DI_OK);
            assert_eq!(count, 2);
            assert_eq!(kb_dev.gdi_calls.load(Ordering::Relaxed), 1);

            // Queue is now empty
            count = 4;
            let hr_empty = handle_get_device_data(
                0,
                kb_ptr,
                size_of::<DIDEVICEOBJECTDATA>() as DWORD,
                out.as_mut_ptr() as *mut c_void,
                &mut count,
                0,
            );
            assert_eq!(hr_empty, DI_OK);
            assert_eq!(count, 0);

            // Virtualized keyboard returns true; non-virtualized 0x11 device returns false (passes through)
            assert!(is_virtualized_device(shm, kb_ptr));
            assert!(!is_virtualized_device(shm, other_ptr));
            assert_eq!(other_dev.gdi_calls.load(Ordering::Relaxed), 1);
            // Non-virtualized GetDeviceData falls through (no orig -> DIERR_INVALIDPARAM)
            count = 4;
            let hr_other = handle_get_device_data(
                0,
                other_ptr,
                size_of::<DIDEVICEOBJECTDATA>() as DWORD,
                out.as_mut_ptr() as *mut c_void,
                &mut count,
                0,
            );
            assert_eq!(hr_other, DIERR_INVALIDPARAM);
            assert_eq!(other_dev.gdi_calls.load(Ordering::Relaxed), 1);
        }

        #[repr(C)]
        struct FakeAnsiOrFlakyDevice {
            vtbl: *const [*mut c_void; 16],
            dev_type: DWORD,
            expected_size: DWORD,
            fail_calls_remaining: AtomicU32,
            gdi_calls: AtomicU32,
        }

        unsafe extern "system" fn fake_get_device_info_ansi_or_flaky(
            this: *mut c_void,
            pdidi: *mut c_void,
        ) -> HRESULT {
            // SAFETY: `this` is a `FakeAnsiOrFlakyDevice` created by our unit test.
            let dev = unsafe { &*(this as *const FakeAnsiOrFlakyDevice) };
            dev.gdi_calls.fetch_add(1, Ordering::Relaxed);
            // SAFETY: Caller passes a 4-byte-aligned buffer of at least `DIDEVICEINSTANCEA_SIZE` (580 B).
            let words = unsafe { core::slice::from_raw_parts_mut(pdidi as *mut u32, 10) };
            let rem = dev.fail_calls_remaining.load(Ordering::Acquire);
            if rem > 0 {
                dev.fail_calls_remaining.fetch_sub(1, Ordering::AcqRel);
                return DIERR_INVALIDPARAM;
            }
            if words[0] != dev.expected_size {
                return DIERR_INVALIDPARAM;
            }
            words[9] = dev.dev_type;
            DI_OK
        }

        #[test]
        fn ansi_device_info_580b_transient_error_not_cached_and_non_sys_guid_classification() {
            assert_eq!(DIDEVICEINSTANCEA_SIZE, 580);
            assert_eq!(DIDEVICEINSTANCEW_SIZE, 1100);

            let mut vtbl = [null_mut(); 16];
            vtbl[VTBL_DIDEV_GET_DEVICE_INFO] =
                fake_get_device_info_ansi_or_flaky as *const () as *mut c_void;

            // 1. ANSI device rejecting 1100B (W) and accepting 580B (A)
            let mut ansi_mouse = FakeAnsiOrFlakyDevice {
                vtbl: &vtbl,
                dev_type: DI8DEVTYPE_MOUSE,
                expected_size: DIDEVICEINSTANCEA_SIZE,
                fail_calls_remaining: AtomicU32::new(0),
                gdi_calls: AtomicU32::new(0),
            };
            let ansi_ptr = (&mut ansi_mouse as *mut FakeAnsiOrFlakyDevice) as *mut c_void;
            assert_eq!(lookup_or_classify_device(ansi_ptr), Some(DeviceKind::Mouse));
            // Tried W (1100 -> fail), then A (580 -> success) = 2 calls, then cached!
            assert_eq!(ansi_mouse.gdi_calls.load(Ordering::Relaxed), 2);
            assert_eq!(lookup_or_classify_device(ansi_ptr), Some(DeviceKind::Mouse));
            assert_eq!(ansi_mouse.gdi_calls.load(Ordering::Relaxed), 2);

            // 2. Transient GetDeviceInfo failure (both W and A fail) must NOT be cached
            let mut flaky_kb = FakeAnsiOrFlakyDevice {
                vtbl: &vtbl,
                dev_type: DI8DEVTYPE_KEYBOARD,
                expected_size: DIDEVICEINSTANCEW_SIZE,
                fail_calls_remaining: AtomicU32::new(2), // fails first W + A attempt
                gdi_calls: AtomicU32::new(0),
            };
            let flaky_ptr = (&mut flaky_kb as *mut FakeAnsiOrFlakyDevice) as *mut c_void;
            assert_eq!(lookup_or_classify_device(flaky_ptr), None);
            assert_eq!(flaky_kb.gdi_calls.load(Ordering::Relaxed), 2);
            // Next attempt retries GetDeviceInfo and succeeds, then caches!
            assert_eq!(
                lookup_or_classify_device(flaky_ptr),
                Some(DeviceKind::Keyboard)
            );
            assert_eq!(flaky_kb.gdi_calls.load(Ordering::Relaxed), 3);
            assert_eq!(
                lookup_or_classify_device(flaky_ptr),
                Some(DeviceKind::Keyboard)
            );
            assert_eq!(flaky_kb.gdi_calls.load(Ordering::Relaxed), 3);

            // 3. Non-sys EnumDevices GUID classifies via COM instead of blindly defaulting to Gamepad
            let custom_guid = GUID {
                data1: 0x1234_5678,
                data2: 0x9ABC,
                data3: 0xDEF0,
                data4: [1, 2, 3, 4, 5, 6, 7, 8],
            };
            let mut non_gp = FakeAnsiOrFlakyDevice {
                vtbl: &vtbl,
                dev_type: 0x11, // DI8DEVTYPE_DEVICE (non-virtualized HID)
                expected_size: DIDEVICEINSTANCEA_SIZE,
                fail_calls_remaining: AtomicU32::new(0),
                gdi_calls: AtomicU32::new(0),
            };
            let non_gp_ptr = (&mut non_gp as *mut FakeAnsiOrFlakyDevice) as *mut c_void;
            assert_eq!(
                classify_created_device(&custom_guid, ansi_ptr),
                Some(Some(DeviceKind::Mouse))
            );
            assert_eq!(
                classify_created_device(&custom_guid, non_gp_ptr),
                Some(None),
                "non-gamepad HID with custom GUID must not be misclassified as Gamepad"
            );
            assert_eq!(
                classify_created_device(&GUID_SYS_KEYBOARD, non_gp_ptr),
                Some(Some(DeviceKind::Keyboard))
            );
            assert_eq!(
                classify_created_device(&GUID_SYS_MOUSE, non_gp_ptr),
                Some(Some(DeviceKind::Mouse))
            );

            // Clean up stack addresses from global cache so later tests remain hermetic.
            if let Ok(mut st) = runtime().lock() {
                let ptrs = [ansi_ptr as usize, flaky_ptr as usize, non_gp_ptr as usize];
                st.devices.retain(|(a, _)| !ptrs.contains(a));
            }
        }

        static LAST_COOP_FLAGS: AtomicU32 = AtomicU32::new(0);
        static COOP_RETURN_HR: AtomicI32 = AtomicI32::new(DI_OK);

        unsafe extern "system" fn mock_set_coop(
            _this: *mut c_void,
            _hwnd: HWND,
            dw_flags: DWORD,
        ) -> HRESULT {
            LAST_COOP_FLAGS.store(dw_flags, Ordering::Release);
            COOP_RETURN_HR.load(Ordering::Acquire)
        }

        #[test]
        fn handle_get_device_state_and_handle_set_coop_cover_all_devices_and_flags() {
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where zeroed is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x9999, 0, 0);
            shm.active.store(1, Ordering::Release);
            let _shm_guard = ScopedTestShm::install(shm);
            let _hooked = ScopedDInputHooked::enable();
            reset_pending_state();

            // 1. handle_get_device_state: Keyboard (256B), Mouse (16B/20B), Gamepad (80B/272B), null
            shm.set_key_down(0x57, true); // 'W' -> DIK 0x11
            let mut kb = [0u8; 256];
            assert_eq!(
                handle_get_device_state(0, null_mut(), 256, kb.as_mut_ptr() as *mut c_void),
                DI_OK
            );
            assert_eq!(kb[0x11], 0x80);
            assert_eq!(
                handle_get_device_state(0, null_mut(), 256, null_mut()),
                E_POINTER
            );

            shm.set_key_down(VK_LBUTTON as usize, true);
            record_mouse_delta(7, -3, 120);
            let mut ms = DIMOUSESTATE::default();
            assert_eq!(
                handle_get_device_state(
                    0,
                    null_mut(),
                    size_of::<DIMOUSESTATE>() as DWORD,
                    (&mut ms as *mut DIMOUSESTATE) as *mut c_void,
                ),
                DI_OK
            );
            assert_eq!(
                (ms.l_x, ms.l_y, ms.l_z, ms.rgb_buttons[0]),
                (7, -3, 120, 0x80)
            );

            record_mouse_delta(-4, 9, 0);
            let mut ms2 = DIMOUSESTATE2::default();
            assert_eq!(
                handle_get_device_state(
                    0,
                    null_mut(),
                    size_of::<DIMOUSESTATE2>() as DWORD,
                    (&mut ms2 as *mut DIMOUSESTATE2) as *mut c_void,
                ),
                DI_OK
            );
            assert_eq!((ms2.l_x, ms2.l_y, ms2.rgb_buttons[0]), (-4, 9, 0x80));

            shm.set_gamepad_state(
                0,
                GamepadState {
                    buttons: GAMEPAD_BTN_A | GAMEPAD_BTN_DPAD_UP,
                    left_trigger: 0,
                    right_trigger: 0,
                    thumb_lx: 32_767,
                    thumb_ly: 0,
                    thumb_rx: 0,
                    thumb_ry: 0,
                },
            );
            let mut js = DIJOYSTATE::default();
            assert_eq!(
                handle_get_device_state(
                    0,
                    null_mut(),
                    size_of::<DIJOYSTATE>() as DWORD,
                    (&mut js as *mut DIJOYSTATE) as *mut c_void,
                ),
                DI_OK
            );
            assert_eq!(js.rgb_buttons[0], 0x80);
            assert_eq!(js.rgdw_pov[0], 0);
            assert_eq!(js.l_x, 65_535);

            let mut js2 = DIJOYSTATE2::default();
            assert_eq!(
                handle_get_device_state(
                    0,
                    null_mut(),
                    size_of::<DIJOYSTATE2>() as DWORD,
                    (&mut js2 as *mut DIJOYSTATE2) as *mut c_void,
                ),
                DI_OK
            );
            assert_eq!(js2.rgb_buttons[0], 0x80);
            assert_eq!(js2.l_x, 65_535);

            // 2. handle_set_coop: rewrites EXCLUSIVE|FOREGROUND when active, passes through when inactive
            struct ScopedOrigSetCoop {
                slot: usize,
                prev: *mut c_void,
            }
            impl Drop for ScopedOrigSetCoop {
                fn drop(&mut self) {
                    ORIG_SET_COOP[self.slot].store(self.prev, Ordering::Release);
                }
            }
            let slot = MAX_VTABLE_VARIANTS - 1;
            let _orig_guard = ScopedOrigSetCoop {
                slot,
                prev: ORIG_SET_COOP[slot]
                    .swap(mock_set_coop as *const () as *mut c_void, Ordering::AcqRel),
            };
            LAST_COOP_FLAGS.store(0, Ordering::Release);
            COOP_RETURN_HR.store(DI_OK, Ordering::Release);

            let hr_active =
                handle_set_coop(slot, null_mut(), 0x9999, DISCL_EXCLUSIVE | DISCL_FOREGROUND);
            assert_eq!(hr_active, DI_OK);
            assert_eq!(
                LAST_COOP_FLAGS.load(Ordering::Acquire),
                DISCL_NONEXCLUSIVE | DISCL_BACKGROUND
            );

            // DISCL_NOWINKEY must be masked out alongside DISCL_FOREGROUND so DirectInput does
            // not reject `DISCL_BACKGROUND | DISCL_NOWINKEY` with E_INVALIDARG.
            let hr_nowinkey = handle_set_coop(
                slot,
                null_mut(),
                0x9999,
                DISCL_FOREGROUND | DISCL_NONEXCLUSIVE | DISCL_NOWINKEY,
            );
            assert_eq!(hr_nowinkey, DI_OK);
            assert_eq!(
                LAST_COOP_FLAGS.load(Ordering::Acquire),
                DISCL_NONEXCLUSIVE | DISCL_BACKGROUND
            );

            // Non-virtualized devices (e.g. physical FFB wheel when gamepad slot 0 is disconnected
            // or non-virtualized HID) pass flags and errors through unmodified even while active.
            let mut vtbl = [null_mut(); 16];
            vtbl[VTBL_DIDEV_GET_DEVICE_INFO] = fake_get_device_info as *const () as *mut c_void;
            let mut kb_dev = FakeComDevice {
                vtbl: &vtbl,
                dev_type: DI8DEVTYPE_KEYBOARD,
                gdi_calls: AtomicU32::new(0),
            };
            let mut ffb_wheel = FakeComDevice {
                vtbl: &vtbl,
                dev_type: DI8DEVTYPE_JOYSTICK_MIN,
                gdi_calls: AtomicU32::new(0),
            };
            let mut other_hid = FakeComDevice {
                vtbl: &vtbl,
                dev_type: 0x11,
                gdi_calls: AtomicU32::new(0),
            };
            let kb_ptr = (&mut kb_dev as *mut FakeComDevice) as *mut c_void;
            let ffb_ptr = (&mut ffb_wheel as *mut FakeComDevice) as *mut c_void;
            let hid_ptr = (&mut other_hid as *mut FakeComDevice) as *mut c_void;

            // Virtualized keyboard strips DISCL_NOWINKEY and rewrites to NONEXCLUSIVE | BACKGROUND.
            COOP_RETURN_HR.store(DI_OK, Ordering::Release);
            assert_eq!(
                handle_set_coop(
                    slot,
                    kb_ptr,
                    0x9999,
                    DISCL_FOREGROUND | DISCL_NONEXCLUSIVE | DISCL_NOWINKEY,
                ),
                DI_OK
            );
            assert_eq!(
                LAST_COOP_FLAGS.load(Ordering::Acquire),
                DISCL_NONEXCLUSIVE | DISCL_BACKGROUND
            );

            // Non-virtualized HID passes through DISCL_EXCLUSIVE | DISCL_FOREGROUND and errors.
            COOP_RETURN_HR.store(DIERR_INVALIDPARAM, Ordering::Release);
            assert_eq!(
                handle_set_coop(slot, hid_ptr, 0x9999, DISCL_EXCLUSIVE | DISCL_FOREGROUND),
                DIERR_INVALIDPARAM
            );
            assert_eq!(
                LAST_COOP_FLAGS.load(Ordering::Acquire),
                DISCL_EXCLUSIVE | DISCL_FOREGROUND
            );

            // Disconnected gamepad slot 0 -> physical FFB wheel passes through unmodified.
            shm.set_gamepad_connected(0, false);
            COOP_RETURN_HR.store(DI_OK, Ordering::Release);
            assert_eq!(
                handle_set_coop(slot, ffb_ptr, 0x9999, DISCL_EXCLUSIVE | DISCL_FOREGROUND),
                DI_OK
            );
            assert_eq!(
                LAST_COOP_FLAGS.load(Ordering::Acquire),
                DISCL_EXCLUSIVE | DISCL_FOREGROUND
            );

            // Clean up stack fake COM device addresses from global cache.
            if let Ok(mut st) = runtime().lock() {
                let ptrs = [kb_ptr as usize, ffb_ptr as usize, hid_ptr as usize];
                st.devices.retain(|(a, _)| !ptrs.contains(a));
            }

            // When active, even if underlying SetCooperativeLevel fails, returns DI_OK
            COOP_RETURN_HR.store(DIERR_INVALIDPARAM, Ordering::Release);
            assert_eq!(
                handle_set_coop(slot, null_mut(), 0x9999, DISCL_EXCLUSIVE),
                DI_OK
            );

            // When inactive, original flags and HRESULT pass through unchanged
            shm.active.store(0, Ordering::Release);
            COOP_RETURN_HR.store(DIERR_INVALIDPARAM, Ordering::Release);
            assert_eq!(
                handle_set_coop(slot, null_mut(), 0x9999, DISCL_EXCLUSIVE | DISCL_FOREGROUND),
                DIERR_INVALIDPARAM
            );
            assert_eq!(
                LAST_COOP_FLAGS.load(Ordering::Acquire),
                DISCL_EXCLUSIVE | DISCL_FOREGROUND
            );
        }
    }
}
