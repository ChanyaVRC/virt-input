//! Driverless, process-isolated XInput hook (`xinput1_4.dll`, `xinput1_3.dll`, `xinput9_1_0.dll`).
//!
//! Hooks `XInputGetState`, `XInputGetStateEx` (ordinal 100), `XInputGetCapabilities`, and
//! `XInputSetState` on any XInput DLL loaded in the target process (including DLLs loaded lazily
//! after injection) without ever force-loading XInput DLLs into processes that do not use them.

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
#[cfg_attr(test, allow(dead_code))]
pub(crate) mod win_xinput {
    use crate::win_hook::active_shm_for_ext;
    use core::ffi::c_void;
    use core::ptr::null_mut;
    use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};
    use minhook::MinHook;
    use virt_input_protocol::GAMEPAD_BTN_GUIDE;

    type DWORD = u32;
    type WORD = u16;
    type BYTE = u8;
    type SHORT = i16;
    type HMODULE = isize;

    const ERROR_SUCCESS: DWORD = 0;
    const ERROR_BAD_ARGUMENTS: DWORD = 160;
    const ERROR_DEVICE_NOT_CONNECTED: DWORD = 1167;
    const XINPUT_DEVTYPE_GAMEPAD: BYTE = 0x01;
    const XINPUT_DEVSUBTYPE_GAMEPAD: BYTE = 0x01;
    const ORDINAL_XINPUT_GET_STATE_EX: usize = 100;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct XINPUT_GAMEPAD {
        pub w_buttons: WORD,
        pub b_left_trigger: BYTE,
        pub b_right_trigger: BYTE,
        pub s_thumb_lx: SHORT,
        pub s_thumb_ly: SHORT,
        pub s_thumb_rx: SHORT,
        pub s_thumb_ry: SHORT,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct XINPUT_STATE {
        pub dw_packet_number: DWORD,
        pub gamepad: XINPUT_GAMEPAD,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct XINPUT_VIBRATION {
        pub w_left_motor_speed: WORD,
        pub w_right_motor_speed: WORD,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct XINPUT_CAPABILITIES {
        pub r#type: BYTE,
        pub sub_type: BYTE,
        pub flags: WORD,
        pub gamepad: XINPUT_GAMEPAD,
        pub vibration: XINPUT_VIBRATION,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> HMODULE;
        fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> *mut c_void;
    }

    type FnXInputGetState = unsafe extern "system" fn(DWORD, *mut XINPUT_STATE) -> DWORD;
    type FnXInputGetCapabilities =
        unsafe extern "system" fn(DWORD, DWORD, *mut XINPUT_CAPABILITIES) -> DWORD;
    type FnXInputSetState = unsafe extern "system" fn(DWORD, *const XINPUT_VIBRATION) -> DWORD;

    const MODULE_COUNT: usize = 3;
    const XINPUT_1_4_W: &[u16] = &[
        b'x' as u16,
        b'i' as u16,
        b'n' as u16,
        b'p' as u16,
        b'u' as u16,
        b't' as u16,
        b'1' as u16,
        b'_' as u16,
        b'4' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    const XINPUT_1_3_W: &[u16] = &[
        b'x' as u16,
        b'i' as u16,
        b'n' as u16,
        b'p' as u16,
        b'u' as u16,
        b't' as u16,
        b'1' as u16,
        b'_' as u16,
        b'3' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    const XINPUT_9_1_0_W: &[u16] = &[
        b'x' as u16,
        b'i' as u16,
        b'n' as u16,
        b'p' as u16,
        b'u' as u16,
        b't' as u16,
        b'9' as u16,
        b'_' as u16,
        b'1' as u16,
        b'_' as u16,
        b'0' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    const MODULE_NAMES_W: [&[u16]; MODULE_COUNT] = [XINPUT_1_4_W, XINPUT_1_3_W, XINPUT_9_1_0_W];

    static HOOKED_MODULES_MASK: AtomicU8 = AtomicU8::new(0);

    static ORIG_GET_STATE: [AtomicPtr<c_void>; MODULE_COUNT] = [
        AtomicPtr::new(null_mut()),
        AtomicPtr::new(null_mut()),
        AtomicPtr::new(null_mut()),
    ];
    static ORIG_GET_STATE_EX: [AtomicPtr<c_void>; MODULE_COUNT] = [
        AtomicPtr::new(null_mut()),
        AtomicPtr::new(null_mut()),
        AtomicPtr::new(null_mut()),
    ];
    static ORIG_GET_CAPABILITIES: [AtomicPtr<c_void>; MODULE_COUNT] = [
        AtomicPtr::new(null_mut()),
        AtomicPtr::new(null_mut()),
        AtomicPtr::new(null_mut()),
    ];
    static ORIG_SET_STATE: [AtomicPtr<c_void>; MODULE_COUNT] = [
        AtomicPtr::new(null_mut()),
        AtomicPtr::new(null_mut()),
        AtomicPtr::new(null_mut()),
    ];

    fn handle_get_state(
        slot: usize,
        dw_user_index: DWORD,
        p_state: *mut XINPUT_STATE,
        include_guide: bool,
    ) -> DWORD {
        if let Some(shm) = active_shm_for_ext()
            && let Some((packet_number, gs)) = shm.read_gamepad_state(dw_user_index)
        {
            if p_state.is_null() {
                return ERROR_BAD_ARGUMENTS;
            }
            let buttons = if include_guide {
                gs.buttons
            } else {
                gs.buttons & !GAMEPAD_BTN_GUIDE
            };
            // SAFETY: Caller passed a non-null writable `XINPUT_STATE*` per Win32 contract.
            unsafe {
                *p_state = XINPUT_STATE {
                    dw_packet_number: packet_number,
                    gamepad: XINPUT_GAMEPAD {
                        w_buttons: buttons,
                        b_left_trigger: gs.left_trigger,
                        b_right_trigger: gs.right_trigger,
                        s_thumb_lx: gs.thumb_lx,
                        s_thumb_ly: gs.thumb_ly,
                        s_thumb_rx: gs.thumb_rx,
                        s_thumb_ry: gs.thumb_ry,
                    },
                };
            }
            return ERROR_SUCCESS;
        }
        let orig = if include_guide {
            ORIG_GET_STATE_EX[slot].load(Ordering::Acquire)
        } else {
            ORIG_GET_STATE[slot].load(Ordering::Acquire)
        };
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `XInputGetState(Ex)`'s ABI.
            let f: FnXInputGetState = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original arguments unchanged.
            return unsafe { f(dw_user_index, p_state) };
        }
        ERROR_DEVICE_NOT_CONNECTED
    }

    fn handle_get_capabilities(
        slot: usize,
        dw_user_index: DWORD,
        dw_flags: DWORD,
        p_caps: *mut XINPUT_CAPABILITIES,
    ) -> DWORD {
        if let Some(shm) = active_shm_for_ext()
            && shm.is_gamepad_connected(dw_user_index)
        {
            if p_caps.is_null() {
                return ERROR_BAD_ARGUMENTS;
            }
            // SAFETY: Caller passed a non-null writable `XINPUT_CAPABILITIES*` per Win32 contract.
            unsafe {
                *p_caps = XINPUT_CAPABILITIES {
                    r#type: XINPUT_DEVTYPE_GAMEPAD,
                    sub_type: XINPUT_DEVSUBTYPE_GAMEPAD,
                    flags: 0,
                    gamepad: XINPUT_GAMEPAD {
                        w_buttons: 0xF3FF,
                        b_left_trigger: 0xFF,
                        b_right_trigger: 0xFF,
                        s_thumb_lx: -64,
                        s_thumb_ly: -64,
                        s_thumb_rx: -64,
                        s_thumb_ry: -64,
                    },
                    vibration: XINPUT_VIBRATION {
                        w_left_motor_speed: 0xFF00,
                        w_right_motor_speed: 0xFF00,
                    },
                };
            }
            return ERROR_SUCCESS;
        }
        let orig = ORIG_GET_CAPABILITIES[slot].load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `XInputGetCapabilities`'s ABI.
            let f: FnXInputGetCapabilities = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original arguments unchanged.
            return unsafe { f(dw_user_index, dw_flags, p_caps) };
        }
        ERROR_DEVICE_NOT_CONNECTED
    }

    fn handle_set_state(
        slot: usize,
        dw_user_index: DWORD,
        p_vibration: *const XINPUT_VIBRATION,
    ) -> DWORD {
        if let Some(shm) = active_shm_for_ext()
            && shm.is_gamepad_connected(dw_user_index)
        {
            if p_vibration.is_null() {
                return ERROR_BAD_ARGUMENTS;
            }
            // SAFETY: Caller passed a non-null readable `XINPUT_VIBRATION*` per Win32 contract.
            let vib = unsafe { *p_vibration };
            shm.write_gamepad_vibration(
                dw_user_index,
                vib.w_left_motor_speed,
                vib.w_right_motor_speed,
            );
            return ERROR_SUCCESS;
        }
        let orig = ORIG_SET_STATE[slot].load(Ordering::Acquire);
        if !orig.is_null() {
            // SAFETY: `orig` is the MinHook trampoline matching `XInputSetState`'s ABI.
            let f: FnXInputSetState = unsafe { core::mem::transmute(orig) };
            // SAFETY: Forwarding original arguments unchanged.
            return unsafe { f(dw_user_index, p_vibration) };
        }
        ERROR_DEVICE_NOT_CONNECTED
    }

    macro_rules! define_xinput_slot_detours {
        ($idx:expr, $gs:ident, $gse:ident, $gc:ident, $ss:ident) => {
            unsafe extern "system" fn $gs(
                dw_user_index: DWORD,
                p_state: *mut XINPUT_STATE,
            ) -> DWORD {
                handle_get_state($idx, dw_user_index, p_state, false)
            }
            unsafe extern "system" fn $gse(
                dw_user_index: DWORD,
                p_state: *mut XINPUT_STATE,
            ) -> DWORD {
                handle_get_state($idx, dw_user_index, p_state, true)
            }
            unsafe extern "system" fn $gc(
                dw_user_index: DWORD,
                dw_flags: DWORD,
                p_caps: *mut XINPUT_CAPABILITIES,
            ) -> DWORD {
                handle_get_capabilities($idx, dw_user_index, dw_flags, p_caps)
            }
            unsafe extern "system" fn $ss(
                dw_user_index: DWORD,
                p_vib: *const XINPUT_VIBRATION,
            ) -> DWORD {
                handle_set_state($idx, dw_user_index, p_vib)
            }
        };
    }

    define_xinput_slot_detours!(0, gs_0, gse_0, gc_0, ss_0);
    define_xinput_slot_detours!(1, gs_1, gse_1, gc_1, ss_1);
    define_xinput_slot_detours!(2, gs_2, gse_2, gc_2, ss_2);

    fn detours_for_slot(slot: usize) -> (*mut c_void, *mut c_void, *mut c_void, *mut c_void) {
        match slot {
            0 => (
                gs_0 as *mut c_void,
                gse_0 as *mut c_void,
                gc_0 as *mut c_void,
                ss_0 as *mut c_void,
            ),
            1 => (
                gs_1 as *mut c_void,
                gse_1 as *mut c_void,
                gc_1 as *mut c_void,
                ss_1 as *mut c_void,
            ),
            _ => (
                gs_2 as *mut c_void,
                gse_2 as *mut c_void,
                gc_2 as *mut c_void,
                ss_2 as *mut c_void,
            ),
        }
    }

    fn hook_proc(target: *mut c_void, detour: *mut c_void, orig_slot: &AtomicPtr<c_void>) -> bool {
        if target.is_null() {
            return false;
        }
        // SAFETY: `target` is an export retrieved from `GetProcAddress` on a loaded XInput module
        // and `detour` has the exact `extern "system"` ABI of that XInput export. Trampoline is
        // stored with `Release` BEFORE enabling this specific target hook.
        unsafe {
            if let Ok(orig) = MinHook::create_hook(target, detour) {
                orig_slot.store(orig, Ordering::Release);
                if MinHook::enable_hook(target).is_ok() {
                    return true;
                }
                orig_slot.store(null_mut(), Ordering::Release);
            }
        }
        false
    }

    /// Scans for already-loaded XInput DLLs (`xinput1_4`, `xinput1_3`, `xinput9_1_0`) without
    /// loading any new DLL into the process, and installs MinHook detours on newly discovered ones.
    ///
    /// Returns `true` if at least one XInput DLL is hooked in this process.
    pub fn scan_and_hook_loaded_xinput() -> bool {
        let mut cur_mask = HOOKED_MODULES_MASK.load(Ordering::Acquire);
        if cur_mask == 0b111 {
            return true;
        }
        for (slot, wide) in MODULE_NAMES_W.iter().enumerate() {
            let bit = 1u8 << slot;
            if (cur_mask & bit) != 0 {
                continue;
            }
            // SAFETY: `wide` is a static NUL-terminated UTF-16 slice; `GetModuleHandleW` never loads new DLLs.
            let h_mod = unsafe { GetModuleHandleW(wide.as_ptr()) };
            if h_mod == 0 {
                continue;
            }
            let (d_gs, d_gse, d_gc, d_ss) = detours_for_slot(slot);
            // SAFETY: `h_mod` is a valid loaded module handle; export names are NUL-terminated ASCII
            // and ordinal 100 (`MAKEINTRESOURCEA(100)`) is standard for `XInputGetStateEx`.
            let (p_gs, p_gse, p_gc, p_ss) = unsafe {
                (
                    GetProcAddress(h_mod, c"XInputGetState".as_ptr() as *const u8),
                    GetProcAddress(h_mod, ORDINAL_XINPUT_GET_STATE_EX as *const u8),
                    GetProcAddress(h_mod, c"XInputGetCapabilities".as_ptr() as *const u8),
                    GetProcAddress(h_mod, c"XInputSetState".as_ptr() as *const u8),
                )
            };

            let mut hooked_here = false;
            hooked_here |= hook_proc(p_gs, d_gs, &ORIG_GET_STATE[slot]);
            if !p_gse.is_null() && p_gse != p_gs {
                hooked_here |= hook_proc(p_gse, d_gse, &ORIG_GET_STATE_EX[slot]);
            }
            hooked_here |= hook_proc(p_gc, d_gc, &ORIG_GET_CAPABILITIES[slot]);
            hooked_here |= hook_proc(p_ss, d_ss, &ORIG_SET_STATE[slot]);

            if hooked_here {
                cur_mask |= bit;
                HOOKED_MODULES_MASK.fetch_or(bit, Ordering::AcqRel);
            }
        }
        cur_mask != 0
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::win_hook::test_helpers::ScopedTestShm;
        use core::mem::{MaybeUninit, size_of};
        use virt_input_protocol::{
            GAMEPAD_BTN_A, GAMEPAD_BTN_GUIDE, GAMEPAD_BTN_X, GamepadState, SharedVirtInputState,
        };

        #[test]
        fn xinput_abi_sizes_and_detour_roundtrip_work() {
            assert_eq!(size_of::<XINPUT_GAMEPAD>(), 12);
            assert_eq!(size_of::<XINPUT_STATE>(), 16);
            assert_eq!(size_of::<XINPUT_VIBRATION>(), 4);
            assert_eq!(size_of::<XINPUT_CAPABILITIES>(), 20);

            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where all-zero is valid.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(0x7777, 0, 0);
            shm.active.store(1, Ordering::Release);
            let _guard = ScopedTestShm::install(shm);

            shm.set_gamepad_state(
                0,
                GamepadState {
                    buttons: GAMEPAD_BTN_A | GAMEPAD_BTN_X | GAMEPAD_BTN_GUIDE,
                    left_trigger: 200,
                    right_trigger: 120,
                    thumb_lx: 15000,
                    thumb_ly: -16000,
                    thumb_rx: 32000,
                    thumb_ry: -32000,
                },
            );

            // Standard XInputGetState masks out Guide bit
            let mut st = XINPUT_STATE::default();
            assert_eq!(handle_get_state(0, 0, &mut st, false), ERROR_SUCCESS);
            assert_eq!(st.gamepad.w_buttons, GAMEPAD_BTN_A | GAMEPAD_BTN_X);
            assert_eq!(st.gamepad.b_left_trigger, 200);
            assert_eq!(st.gamepad.b_right_trigger, 120);
            assert_eq!(
                (st.gamepad.s_thumb_lx, st.gamepad.s_thumb_ly),
                (15000, -16000)
            );
            assert_eq!(
                (st.gamepad.s_thumb_rx, st.gamepad.s_thumb_ry),
                (32000, -32000)
            );

            // XInputGetStateEx preserves Guide bit
            let mut st_ex = XINPUT_STATE::default();
            assert_eq!(handle_get_state(0, 0, &mut st_ex, true), ERROR_SUCCESS);
            assert_eq!(
                st_ex.gamepad.w_buttons,
                GAMEPAD_BTN_A | GAMEPAD_BTN_X | GAMEPAD_BTN_GUIDE
            );

            // Capabilities returns gamepad descriptor
            let mut caps = XINPUT_CAPABILITIES::default();
            assert_eq!(handle_get_capabilities(0, 0, 0, &mut caps), ERROR_SUCCESS);
            assert_eq!(caps.r#type, XINPUT_DEVTYPE_GAMEPAD);
            assert_eq!(caps.sub_type, XINPUT_DEVSUBTYPE_GAMEPAD);

            // SetState records rumble motors in SHM
            let vib = XINPUT_VIBRATION {
                w_left_motor_speed: 50000,
                w_right_motor_speed: 25000,
            };
            assert_eq!(handle_set_state(0, 0, &vib), ERROR_SUCCESS);
            let recorded = shm.read_gamepad_vibration(0);
            assert_eq!(recorded.left_motor_speed, 50000);
            assert_eq!(recorded.right_motor_speed, 25000);
            assert_eq!(recorded.seq, 1);

            // Disconnected slot 1 falls through (no orig -> ERROR_DEVICE_NOT_CONNECTED)
            assert_eq!(
                handle_get_state(0, 1, &mut st, false),
                ERROR_DEVICE_NOT_CONNECTED
            );
        }
    }
}
