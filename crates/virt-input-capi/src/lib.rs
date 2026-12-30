//! C-ABI (`cdylib` + `rlib`) bindings for `virt-input-host`.
//!
//! Designed for C, C++, C# (P/Invoke), Python (`ctypes`), and Unity native plugins.
//! Every `extern "C"` entrypoint validates pointers/arguments, wraps execution in
//! `std::panic::catch_unwind`, and records human-readable error strings in a thread-local buffer.

use std::cell::RefCell;
use std::ffi::{CStr, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use virt_input_host::{
    AntiCheatPolicy, AttachConfig, CoordSpace, GamepadState, MouseButton, TimingProfile,
    VirtInputSession,
};

pub const VIRT_INPUT_OK: i32 = 0;
pub const VIRT_INPUT_ERR_NULL_ARG: i32 = -1;
pub const VIRT_INPUT_ERR_INVALID_UTF8: i32 = -2;
pub const VIRT_INPUT_ERR_INVALID_ARG: i32 = -3;
pub const VIRT_INPUT_ERR_RUNTIME: i32 = -4;
pub const VIRT_INPUT_ERR_PANIC: i32 = -5;

pub const VIRT_INPUT_POLICY_STRICT: u32 = 0;
pub const VIRT_INPUT_POLICY_TARGET_ONLY: u32 = 1;
pub const VIRT_INPUT_POLICY_DISABLED: u32 = 2;

pub const VIRT_INPUT_TIMING_GAME_FRAME_DEFAULT: u32 = 0;
pub const VIRT_INPUT_TIMING_DESKTOP_UI: u32 = 1;
pub const VIRT_INPUT_TIMING_INSTANT: u32 = 2;

pub const VIRT_INPUT_COORD_SCREEN: u32 = 0;
pub const VIRT_INPUT_COORD_CLIENT: u32 = 1;
pub const VIRT_INPUT_COORD_NORMALIZED: u32 = 2;

pub const VIRT_INPUT_BTN_LEFT: u32 = 0;
pub const VIRT_INPUT_BTN_RIGHT: u32 = 1;
pub const VIRT_INPUT_BTN_MIDDLE: u32 = 2;
pub const VIRT_INPUT_BTN_X1: u32 = 3;
pub const VIRT_INPUT_BTN_X2: u32 = 4;

pub const VIRT_INPUT_NUL_TERMINATED: usize = usize::MAX;

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_last_error(msg: impl Into<String>) {
    let _ = LAST_ERROR.try_with(|slot| {
        if let Ok(mut s) = slot.try_borrow_mut() {
            *s = msg.into();
        }
    });
}

fn clear_last_error() {
    let _ = LAST_ERROR.try_with(|slot| {
        if let Ok(mut s) = slot.try_borrow_mut() {
            s.clear();
        }
    });
}

fn guard_ffi<F: FnOnce() -> Result<(), (i32, String)>>(f: F) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => {
            clear_last_error();
            VIRT_INPUT_OK
        }
        Ok(Err((code, msg))) => {
            set_last_error(msg);
            code
        }
        Err(_) => {
            set_last_error("unexpected Rust panic across FFI boundary");
            VIRT_INPUT_ERR_PANIC
        }
    }
}

/// Opaque session handle owned by the caller until passed to [`virt_input_detach`].
pub struct VirtInputHandle {
    session: VirtInputSession,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VirtInputAttachOptions {
    pub struct_size: u32,
    pub pid: u32,
    pub hwnd: u64,
    pub dll_path_utf8: *const c_char,
    pub guard_policy: u32,
    pub timing_profile: u32,
    pub coord_space: u32,
    pub spoof_window_visibility: u8,
    pub route_child_windows: u8,
    pub _reserved: [u8; 2],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VirtInputCStatus {
    pub struct_size: u32,
    pub attached: u8,
    pub active: u8,
    pub wndproc_subclassed: u8,
    pub _pad0: u8,
    pub pid: u32,
    pub dll_arch_bits: u32,
    pub hwnd: u64,
    pub hooks_installed_mask: u32,
    pub _pad1: u32,
    pub events_sent: u64,
    pub dll_events_processed: u64,
    pub host_generation: u64,
    pub dll_generation: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VirtInputGamepadState {
    pub buttons: u16,
    pub left_trigger: u8,
    pub right_trigger: u8,
    pub thumb_lx: i16,
    pub thumb_ly: i16,
    pub thumb_rx: i16,
    pub thumb_ry: i16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VirtInputGamepadVibration {
    pub left_motor_speed: u16,
    pub right_motor_speed: u16,
    pub seq: u32,
}

fn decode_policy(v: u32) -> Result<AntiCheatPolicy, (i32, String)> {
    match v {
        VIRT_INPUT_POLICY_STRICT => Ok(AntiCheatPolicy::Strict),
        VIRT_INPUT_POLICY_TARGET_ONLY => Ok(AntiCheatPolicy::TargetOnly),
        VIRT_INPUT_POLICY_DISABLED => Ok(AntiCheatPolicy::Disabled),
        other => Err((
            VIRT_INPUT_ERR_INVALID_ARG,
            format!("invalid guard_policy: {other}"),
        )),
    }
}

fn decode_timing(v: u32) -> Result<TimingProfile, (i32, String)> {
    match v {
        VIRT_INPUT_TIMING_GAME_FRAME_DEFAULT => Ok(TimingProfile::GameFrameDefault),
        VIRT_INPUT_TIMING_DESKTOP_UI => Ok(TimingProfile::DesktopUi),
        VIRT_INPUT_TIMING_INSTANT => Ok(TimingProfile::Instant),
        other => Err((
            VIRT_INPUT_ERR_INVALID_ARG,
            format!("invalid timing_profile: {other}"),
        )),
    }
}

fn decode_coord(v: u32) -> Result<CoordSpace, (i32, String)> {
    match v {
        VIRT_INPUT_COORD_SCREEN => Ok(CoordSpace::Screen),
        VIRT_INPUT_COORD_CLIENT => Ok(CoordSpace::Client),
        VIRT_INPUT_COORD_NORMALIZED => Ok(CoordSpace::Normalized),
        other => Err((
            VIRT_INPUT_ERR_INVALID_ARG,
            format!("invalid coord_space: {other}"),
        )),
    }
}

fn decode_button(v: u32) -> Result<MouseButton, (i32, String)> {
    match v {
        VIRT_INPUT_BTN_LEFT => Ok(MouseButton::Left),
        VIRT_INPUT_BTN_RIGHT => Ok(MouseButton::Right),
        VIRT_INPUT_BTN_MIDDLE => Ok(MouseButton::Middle),
        VIRT_INPUT_BTN_X1 => Ok(MouseButton::X1),
        VIRT_INPUT_BTN_X2 => Ok(MouseButton::X2),
        other => Err((
            VIRT_INPUT_ERR_INVALID_ARG,
            format!("invalid mouse button: {other}"),
        )),
    }
}

/// Borrows an opaque handle pointer as `&VirtInputSession` after null-checking.
///
/// # Safety
/// Caller must pass either null or a valid live pointer returned by [`virt_input_attach`] that has
/// not yet been passed to [`virt_input_detach`].
unsafe fn borrow_handle<'a>(
    handle: *mut VirtInputHandle,
) -> Result<&'a VirtInputSession, (i32, String)> {
    if handle.is_null() {
        return Err((VIRT_INPUT_ERR_NULL_ARG, "handle is null".to_string()));
    }
    // SAFETY: Caller upholds the FFI contract that non-null `handle` points to a live
    // `Box<VirtInputHandle>` allocated by `virt_input_attach` and not concurrently freed.
    let h = unsafe { &*handle };
    Ok(&h.session)
}

/// Returns a default-initialized [`VirtInputAttachOptions`] with `struct_size` populated.
#[unsafe(no_mangle)]
pub extern "C" fn virt_input_default_attach_options(pid: u32, hwnd: u64) -> VirtInputAttachOptions {
    VirtInputAttachOptions {
        struct_size: std::mem::size_of::<VirtInputAttachOptions>() as u32,
        pid,
        hwnd,
        dll_path_utf8: std::ptr::null(),
        guard_policy: VIRT_INPUT_POLICY_STRICT,
        timing_profile: VIRT_INPUT_TIMING_GAME_FRAME_DEFAULT,
        coord_space: VIRT_INPUT_COORD_SCREEN,
        spoof_window_visibility: 0,
        route_child_windows: 1,
        _reserved: [0; 2],
    }
}

/// Copies the calling thread's last error message into `buf` (UTF-8, NUL-terminated).
///
/// Returns the total byte length of the error message (excluding NUL). Pass `buf = NULL` or
/// `buf_len = 0` to query the required length.
///
/// # Safety
/// If `buf` is non-null and `buf_len > 0`, `buf` must be valid for writes of `buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_last_error(buf: *mut c_char, buf_len: usize) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        if !buf.is_null() && buf_len > 0 {
            // SAFETY: Caller guarantees `buf` is writable for `buf_len > 0` bytes; writing a
            // leading NUL ensures a valid empty C string even if TLS access or borrow fails.
            unsafe {
                *buf = 0;
            }
        }
        LAST_ERROR
            .try_with(|slot| {
                let Ok(msg) = slot.try_borrow() else {
                    return 0;
                };
                let bytes = msg.as_bytes();
                if !buf.is_null() && buf_len > 0 {
                    let mut copy_len = bytes.len().min(buf_len - 1);
                    while copy_len > 0 && !msg.is_char_boundary(copy_len) {
                        copy_len -= 1;
                    }
                    if copy_len > 0 {
                        // SAFETY: Caller guarantees `buf` is writable for `buf_len` bytes and
                        // `copy_len < buf_len`. Source is thread-local heap memory, non-overlapping.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                bytes.as_ptr(),
                                buf.cast::<u8>(),
                                copy_len,
                            );
                        }
                    }
                    // SAFETY: `copy_len <= buf_len - 1`, so offset `copy_len` is within `buf`.
                    unsafe {
                        *buf.add(copy_len) = 0;
                    }
                }
                bytes.len()
            })
            .unwrap_or(0)
    }))
    .unwrap_or(0)
}

/// Attaches to the target process/window and writes an opaque handle to `*out_handle`.
///
/// # Safety
/// `opts` must be a valid pointer to [`VirtInputAttachOptions`] (with `struct_size` set),
/// `out_handle` must be a valid writable pointer, and `opts.dll_path_utf8`, if non-null, must
/// point to a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_attach(
    opts: *const VirtInputAttachOptions,
    out_handle: *mut *mut VirtInputHandle,
) -> i32 {
    guard_ffi(|| {
        if opts.is_null() {
            return Err((VIRT_INPUT_ERR_NULL_ARG, "opts is null".to_string()));
        }
        if out_handle.is_null() {
            return Err((VIRT_INPUT_ERR_NULL_ARG, "out_handle is null".to_string()));
        }
        // SAFETY: `out_handle` was null-checked and caller guarantees it is writable.
        unsafe {
            *out_handle = std::ptr::null_mut();
        }
        // SAFETY: `opts` was null-checked and caller guarantees at least the leading `struct_size`
        // field (`u32`) is initialized before full struct size validation.
        let caller_size = unsafe { std::ptr::addr_of!((*opts).struct_size).read_unaligned() };
        let expected_size = std::mem::size_of::<VirtInputAttachOptions>() as u32;
        if caller_size != expected_size {
            return Err((
                VIRT_INPUT_ERR_INVALID_ARG,
                format!(
                    "VirtInputAttachOptions.struct_size mismatch: got {caller_size}, expected {expected_size}"
                ),
            ));
        }
        // SAFETY: `opts` was null-checked and `struct_size == size_of::<VirtInputAttachOptions>()`,
        // so the full `VirtInputAttachOptions` struct is valid to read.
        let o = unsafe { *opts };

        let mut cfg = AttachConfig::new(o.pid, o.hwnd as isize);
        cfg.guard_policy = decode_policy(o.guard_policy)?;
        cfg.timing = decode_timing(o.timing_profile)?;
        cfg.coord_space = decode_coord(o.coord_space)?;
        cfg.spoof_window_visibility = o.spoof_window_visibility != 0;
        cfg.route_child_windows = o.route_child_windows != 0;

        if !o.dll_path_utf8.is_null() {
            // SAFETY: Caller guarantees non-null `dll_path_utf8` is a NUL-terminated C string.
            let cstr = unsafe { CStr::from_ptr(o.dll_path_utf8) };
            let s = cstr.to_str().map_err(|e| {
                (
                    VIRT_INPUT_ERR_INVALID_UTF8,
                    format!("dll_path_utf8 is not valid UTF-8: {e}"),
                )
            })?;
            if !s.is_empty() {
                cfg.dll_path = Some(PathBuf::from(s));
            }
        }

        let session =
            VirtInputSession::attach(cfg).map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))?;
        let boxed = Box::new(VirtInputHandle { session });
        // SAFETY: `out_handle` was null-checked and verified writable above.
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        Ok(())
    })
}

/// Cleanly detaches and frees the session handle. Passing `NULL` is a safe no-op returning `0`.
///
/// # Safety
/// `handle` must be either null or a pointer previously returned by [`virt_input_attach`] that
/// has not already been detached.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_detach(handle: *mut VirtInputHandle) -> i32 {
    guard_ffi(|| {
        if handle.is_null() {
            return Ok(());
        }
        // SAFETY: Caller transfers unique ownership of `Box<VirtInputHandle>` back to Rust.
        let boxed = unsafe { Box::from_raw(handle) };
        boxed.session.detach();
        Ok(())
    })
}

/// Validates `out_status` for nullity and `struct_size` without requiring `VirtInputCStatus`
/// alignment before the size check passes.
///
/// # Safety
/// If `out_status` is non-null, at least the leading `struct_size` (`u32`, 4 bytes) must be
/// readable.
unsafe fn validate_status_out_ptr(out_status: *mut VirtInputCStatus) -> Result<u32, (i32, String)> {
    if out_status.is_null() {
        return Err((VIRT_INPUT_ERR_NULL_ARG, "out_status is null".to_string()));
    }
    // SAFETY: `out_status` was null-checked and caller guarantees at least the leading
    // `struct_size` (`u32`) field is readable before full struct-size validation.
    let caller_size = unsafe { std::ptr::addr_of!((*out_status).struct_size).read_unaligned() };
    let expected_size = std::mem::size_of::<VirtInputCStatus>() as u32;
    if caller_size != expected_size {
        return Err((
            VIRT_INPUT_ERR_INVALID_ARG,
            format!(
                "VirtInputCStatus.struct_size mismatch: got {caller_size}, expected {expected_size}"
            ),
        ));
    }
    Ok(expected_size)
}

/// Reads live status telemetry into `*out_status`.
///
/// # Safety
/// `handle` must be a valid handle and `out_status` must be a valid writable pointer with
/// `out_status->struct_size == sizeof(VirtInputCStatus)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_get_status(
    handle: *mut VirtInputHandle,
    out_status: *mut VirtInputCStatus,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        // SAFETY: Forwarded from FFI contract.
        let expected_size = unsafe { validate_status_out_ptr(out_status)? };

        let st = session.status();
        let c_status = VirtInputCStatus {
            struct_size: expected_size,
            attached: u8::from(st.attached),
            active: u8::from(st.active),
            wndproc_subclassed: u8::from(st.wndproc_subclassed),
            _pad0: 0,
            pid: st.pid.unwrap_or(0),
            dll_arch_bits: st.dll_arch_bits,
            hwnd: st.hwnd.unwrap_or(0) as usize as u64,
            hooks_installed_mask: st.hooks_installed_mask,
            _pad1: 0,
            events_sent: st.events_sent,
            dll_events_processed: st.dll_events_processed,
            host_generation: st.host_generation,
            dll_generation: st.dll_generation,
        };
        // SAFETY: `out_status` was null-checked and caller guarantees it is writable.
        unsafe {
            *out_status = c_status;
        }
        Ok(())
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_mouse_move(
    handle: *mut VirtInputHandle,
    x: i32,
    y: i32,
    buttons_mask: i32,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        session
            .send_mouse_move(x, y, buttons_mask)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_mouse_button(
    handle: *mut VirtInputHandle,
    x: i32,
    y: i32,
    button: u32,
    down: u8,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        let btn = decode_button(button)?;
        session
            .send_mouse_button(x, y, btn, down != 0)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_mouse_click(
    handle: *mut VirtInputHandle,
    x: i32,
    y: i32,
    button: u32,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        let btn = decode_button(button)?;
        session
            .send_mouse_click(x, y, btn)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_mouse_double_click(
    handle: *mut VirtInputHandle,
    x: i32,
    y: i32,
    button: u32,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        let btn = decode_button(button)?;
        session
            .send_mouse_double_click(x, y, btn)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_mouse_drag(
    handle: *mut VirtInputHandle,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    button: u32,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        let btn = decode_button(button)?;
        session
            .send_mouse_drag(x0, y0, x1, y1, btn)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_mouse_relative(
    handle: *mut VirtInputHandle,
    dx: i32,
    dy: i32,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        session
            .send_mouse_relative(dx, dy)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_wheel(handle: *mut VirtInputHandle, delta: i32) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        session
            .send_wheel(delta)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_hwheel(handle: *mut VirtInputHandle, delta: i32) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        session
            .send_hwheel(delta)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_key(
    handle: *mut VirtInputHandle,
    vk: u32,
    down: u8,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        let vk_u16 = u16::try_from(vk).map_err(|_| {
            (
                VIRT_INPUT_ERR_INVALID_ARG,
                format!("vk out of u16 range: {vk}"),
            )
        })?;
        session
            .send_key(vk_u16, down != 0)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_sys_key(
    handle: *mut VirtInputHandle,
    vk: u32,
    down: u8,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        let vk_u16 = u16::try_from(vk).map_err(|_| {
            (
                VIRT_INPUT_ERR_INVALID_ARG,
                format!("vk out of u16 range: {vk}"),
            )
        })?;
        session
            .send_sys_key(vk_u16, down != 0)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// Decodes an FFI UTF-8 text pointer and byte length (or [`VIRT_INPUT_NUL_TERMINATED`]).
///
/// # Safety
/// If `text_utf8` is non-null, it must point to a NUL-terminated string when
/// `text_len == VIRT_INPUT_NUL_TERMINATED`, or be valid for reading `text_len` bytes otherwise.
unsafe fn decode_text_utf8<'a>(
    text_utf8: *const c_char,
    text_len: usize,
) -> Result<&'a str, (i32, String)> {
    if text_utf8.is_null() {
        return Err((VIRT_INPUT_ERR_NULL_ARG, "text_utf8 is null".to_string()));
    }
    if text_len == VIRT_INPUT_NUL_TERMINATED {
        // SAFETY: Caller passed VIRT_INPUT_NUL_TERMINATED, guaranteeing a NUL-terminated string.
        let cstr = unsafe { CStr::from_ptr(text_utf8) };
        cstr.to_str().map_err(|e| {
            (
                VIRT_INPUT_ERR_INVALID_UTF8,
                format!("text_utf8 is not valid UTF-8: {e}"),
            )
        })
    } else if text_len > isize::MAX as usize {
        Err((
            VIRT_INPUT_ERR_INVALID_ARG,
            format!("text_len exceeds isize::MAX: {text_len}"),
        ))
    } else {
        // SAFETY: Caller guarantees `text_utf8` is valid for reading `text_len` bytes, and
        // `text_len <= isize::MAX as usize` was checked above.
        let bytes = unsafe { std::slice::from_raw_parts(text_utf8.cast::<u8>(), text_len) };
        std::str::from_utf8(bytes).map_err(|e| {
            (
                VIRT_INPUT_ERR_INVALID_UTF8,
                format!("text_utf8 is not valid UTF-8: {e}"),
            )
        })
    }
}

/// Sends UTF-8 Unicode text to the target process.
///
/// Pass `text_len = VIRT_INPUT_NUL_TERMINATED` (`usize::MAX`) for a NUL-terminated C string,
/// or an explicit byte length.
///
/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`], and `text_utf8` must be
/// valid for reading `text_len` bytes (or NUL-terminated when `text_len == usize::MAX`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_send_text_utf8(
    handle: *mut VirtInputHandle,
    text_utf8: *const c_char,
    text_len: usize,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        // SAFETY: Forwarded from FFI contract.
        let text = unsafe { decode_text_utf8(text_utf8, text_len)? };
        session
            .send_text_unicode(text)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_set_gamepad_connected(
    handle: *mut VirtInputHandle,
    user_index: u32,
    connected: u8,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        session
            .set_gamepad_connected(user_index, connected != 0)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`], and `state` must be a
/// valid pointer to [`VirtInputGamepadState`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_set_gamepad_state(
    handle: *mut VirtInputHandle,
    user_index: u32,
    state: *const VirtInputGamepadState,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        if state.is_null() {
            return Err((VIRT_INPUT_ERR_NULL_ARG, "state is null".to_string()));
        }
        // SAFETY: `state` was null-checked and caller guarantees initialized memory.
        let s = unsafe { *state };
        session
            .send_gamepad_state(
                user_index,
                GamepadState {
                    buttons: s.buttons,
                    left_trigger: s.left_trigger,
                    right_trigger: s.right_trigger,
                    thumb_lx: s.thumb_lx,
                    thumb_ly: s.thumb_ly,
                    thumb_rx: s.thumb_rx,
                    thumb_ry: s.thumb_ry,
                },
            )
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_reset_gamepad(
    handle: *mut VirtInputHandle,
    user_index: u32,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        session
            .reset_gamepad(user_index)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`], and `out_vib` must be a
/// valid writable pointer to [`VirtInputGamepadVibration`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_get_gamepad_vibration(
    handle: *mut VirtInputHandle,
    user_index: u32,
    out_vib: *mut VirtInputGamepadVibration,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        if out_vib.is_null() {
            return Err((VIRT_INPUT_ERR_NULL_ARG, "out_vib is null".to_string()));
        }
        let vib = session
            .gamepad_vibration(user_index)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))?;
        // SAFETY: `out_vib` was null-checked and caller guarantees writable memory.
        unsafe {
            *out_vib = VirtInputGamepadVibration {
                left_motor_speed: vib.left_motor_speed,
                right_motor_speed: vib.right_motor_speed,
                seq: vib.seq,
            };
        }
        Ok(())
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_retarget_hwnd(
    handle: *mut VirtInputHandle,
    new_hwnd: u64,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        session
            .retarget_hwnd(new_hwnd as isize)
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`virt_input_attach`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn virt_input_release_all(handle: *mut VirtInputHandle) -> i32 {
    guard_ffi(|| {
        // SAFETY: Forwarded from FFI contract.
        let session = unsafe { borrow_handle(handle)? };
        session
            .release_all()
            .map_err(|e| (VIRT_INPUT_ERR_RUNTIME, e.to_string()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn c_abi_struct_layouts_and_header_match() {
        assert_eq!(size_of::<VirtInputCStatus>(), 64);
        assert_eq!(align_of::<VirtInputCStatus>(), 8);
        assert_eq!(offset_of!(VirtInputCStatus, struct_size), 0);
        assert_eq!(offset_of!(VirtInputCStatus, attached), 4);
        assert_eq!(offset_of!(VirtInputCStatus, active), 5);
        assert_eq!(offset_of!(VirtInputCStatus, wndproc_subclassed), 6);
        assert_eq!(offset_of!(VirtInputCStatus, pid), 8);
        assert_eq!(offset_of!(VirtInputCStatus, dll_arch_bits), 12);
        assert_eq!(offset_of!(VirtInputCStatus, hwnd), 16);
        assert_eq!(offset_of!(VirtInputCStatus, hooks_installed_mask), 24);
        assert_eq!(offset_of!(VirtInputCStatus, events_sent), 32);
        assert_eq!(offset_of!(VirtInputCStatus, dll_events_processed), 40);
        assert_eq!(offset_of!(VirtInputCStatus, host_generation), 48);
        assert_eq!(offset_of!(VirtInputCStatus, dll_generation), 56);

        assert_eq!(size_of::<VirtInputGamepadState>(), 12);
        assert_eq!(align_of::<VirtInputGamepadState>(), 2);
        assert_eq!(offset_of!(VirtInputGamepadState, buttons), 0);
        assert_eq!(offset_of!(VirtInputGamepadState, left_trigger), 2);
        assert_eq!(offset_of!(VirtInputGamepadState, right_trigger), 3);
        assert_eq!(offset_of!(VirtInputGamepadState, thumb_lx), 4);
        assert_eq!(offset_of!(VirtInputGamepadState, thumb_ly), 6);
        assert_eq!(offset_of!(VirtInputGamepadState, thumb_rx), 8);
        assert_eq!(offset_of!(VirtInputGamepadState, thumb_ry), 10);

        assert_eq!(size_of::<VirtInputGamepadVibration>(), 8);
        assert_eq!(align_of::<VirtInputGamepadVibration>(), 4);
        assert_eq!(offset_of!(VirtInputGamepadVibration, left_motor_speed), 0);
        assert_eq!(offset_of!(VirtInputGamepadVibration, right_motor_speed), 2);
        assert_eq!(offset_of!(VirtInputGamepadVibration, seq), 4);

        assert_eq!(size_of::<VirtInputAttachOptions>(), 40);
        assert_eq!(align_of::<VirtInputAttachOptions>(), 8);
        assert_eq!(offset_of!(VirtInputAttachOptions, struct_size), 0);
        assert_eq!(offset_of!(VirtInputAttachOptions, pid), 4);
        assert_eq!(offset_of!(VirtInputAttachOptions, hwnd), 8);
        assert_eq!(offset_of!(VirtInputAttachOptions, dll_path_utf8), 16);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(offset_of!(VirtInputAttachOptions, guard_policy), 24);
            assert_eq!(offset_of!(VirtInputAttachOptions, timing_profile), 28);
            assert_eq!(offset_of!(VirtInputAttachOptions, coord_space), 32);
            assert_eq!(
                offset_of!(VirtInputAttachOptions, spoof_window_visibility),
                36
            );
            assert_eq!(offset_of!(VirtInputAttachOptions, route_child_windows), 37);
            assert_eq!(offset_of!(VirtInputAttachOptions, _reserved), 38);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(offset_of!(VirtInputAttachOptions, guard_policy), 20);
            assert_eq!(offset_of!(VirtInputAttachOptions, timing_profile), 24);
            assert_eq!(offset_of!(VirtInputAttachOptions, coord_space), 28);
            assert_eq!(
                offset_of!(VirtInputAttachOptions, spoof_window_visibility),
                32
            );
            assert_eq!(offset_of!(VirtInputAttachOptions, route_child_windows), 33);
            assert_eq!(offset_of!(VirtInputAttachOptions, _reserved), 34);
        }

        let opts = virt_input_default_attach_options(42, 0x100);
        assert_eq!(
            opts.struct_size as usize,
            size_of::<VirtInputAttachOptions>()
        );
        assert_eq!(opts.pid, 42);
        assert_eq!(opts.hwnd, 0x100);
        assert_eq!(opts.route_child_windows, 1);

        let header = include_str!("../include/virt_input.h");
        for sym in [
            "virt_input_default_attach_options",
            "virt_input_last_error",
            "virt_input_attach",
            "virt_input_detach",
            "virt_input_get_status",
            "virt_input_send_mouse_move",
            "virt_input_send_mouse_button",
            "virt_input_send_mouse_click",
            "virt_input_send_mouse_double_click",
            "virt_input_send_mouse_drag",
            "virt_input_send_mouse_relative",
            "virt_input_send_wheel",
            "virt_input_send_hwheel",
            "virt_input_send_key",
            "virt_input_send_sys_key",
            "virt_input_send_text_utf8",
            "virt_input_set_gamepad_connected",
            "virt_input_set_gamepad_state",
            "virt_input_reset_gamepad",
            "virt_input_get_gamepad_vibration",
            "virt_input_retarget_hwnd",
            "virt_input_release_all",
            "VIRT_INPUT_OK",
            "VIRT_INPUT_ERR_NULL_ARG",
            "VIRT_INPUT_ERR_INVALID_UTF8",
            "VIRT_INPUT_ERR_INVALID_ARG",
            "VIRT_INPUT_ERR_RUNTIME",
            "VIRT_INPUT_ERR_PANIC",
        ] {
            assert!(header.contains(sym), "virt_input.h missing symbol {sym}");
        }
    }

    #[test]
    fn null_pointer_and_struct_size_errors_populate_last_error() {
        let mut handle: *mut VirtInputHandle = std::ptr::null_mut();
        // SAFETY: Testing explicit null-argument handling.
        assert_eq!(
            unsafe { virt_input_attach(std::ptr::null(), &mut handle) },
            VIRT_INPUT_ERR_NULL_ARG
        );

        let mut buf = [0u8; 128];
        // SAFETY: `buf` is valid for 128 bytes.
        let len = unsafe { virt_input_last_error(buf.as_mut_ptr().cast(), buf.len()) };
        assert!(len > 0);
        let msg = CStr::from_bytes_until_nul(&buf).unwrap().to_str().unwrap();
        assert!(msg.contains("opts is null"), "unexpected msg: {msg}");

        // Bad struct_size rejected cleanly.
        let mut bad_opts = virt_input_default_attach_options(100, 200);
        bad_opts.struct_size = 4;
        // SAFETY: Testing struct_size validation.
        assert_eq!(
            unsafe { virt_input_attach(&bad_opts, &mut handle) },
            VIRT_INPUT_ERR_INVALID_ARG
        );

        // Undersized 4-byte buffer must be rejected without reading past byte 4.
        let small_buf: [u8; 4] = 4u32.to_ne_bytes();
        #[allow(clippy::cast_ptr_alignment)]
        let small_ptr = small_buf.as_ptr().cast::<VirtInputAttachOptions>();
        // SAFETY: `virt_input_attach` reads only the leading 4-byte `struct_size` before rejecting.
        assert_eq!(
            unsafe { virt_input_attach(small_ptr, &mut handle) },
            VIRT_INPUT_ERR_INVALID_ARG
        );

        // Detaching NULL is a safe no-op.
        // SAFETY: NULL is explicitly permitted by `virt_input_detach`.
        assert_eq!(
            unsafe { virt_input_detach(std::ptr::null_mut()) },
            VIRT_INPUT_OK
        );

        // Calling methods with NULL handle returns VIRT_INPUT_ERR_NULL_ARG.
        // SAFETY: Testing explicit null-argument handling.
        assert_eq!(
            unsafe { virt_input_send_key(std::ptr::null_mut(), 0x41, 1) },
            VIRT_INPUT_ERR_NULL_ARG
        );
        // SAFETY: Testing explicit null-argument handling.
        assert_eq!(
            unsafe { virt_input_send_text_utf8(std::ptr::null_mut(), std::ptr::null(), 0) },
            VIRT_INPUT_ERR_NULL_ARG
        );
    }

    #[test]
    fn decode_text_utf8_handles_nul_terminated_and_rejects_oversized_len() {
        let nul_cstr = c"Hello日本語";
        // SAFETY: Valid NUL-terminated UTF-8 C string.
        let decoded = unsafe { decode_text_utf8(nul_cstr.as_ptr(), VIRT_INPUT_NUL_TERMINATED) };
        assert_eq!(decoded.unwrap(), "Hello日本語");

        let bad_nul: [u8; 3] = [0xFF, 0xFE, 0x00];
        // SAFETY: Valid NUL-terminated byte buffer containing invalid UTF-8.
        let err = unsafe { decode_text_utf8(bad_nul.as_ptr().cast(), VIRT_INPUT_NUL_TERMINATED) }
            .unwrap_err();
        assert_eq!(err.0, VIRT_INPUT_ERR_INVALID_UTF8);

        // `text_len > isize::MAX as usize` (e.g. (size_t)-2 or isize::MAX + 1) must be rejected
        // before calling `slice::from_raw_parts`.
        for bad_len in [(isize::MAX as usize) + 1, usize::MAX - 1] {
            // SAFETY: Non-null pointer; rejected before dereferencing.
            let err = unsafe { decode_text_utf8(nul_cstr.as_ptr(), bad_len) }.unwrap_err();
            assert_eq!(err.0, VIRT_INPUT_ERR_INVALID_ARG);
            assert!(err.1.contains("isize::MAX"), "unexpected err: {}", err.1);
        }
    }

    #[test]
    fn last_error_length_query_and_utf8_boundary_truncation() {
        let jp = "日本語エラー"; // 6 chars * 3 bytes = 18 bytes
        set_last_error(jp);

        // Length queries with NULL or 0-length buffer return full UTF-8 byte length.
        // SAFETY: NULL / 0-length query is explicitly permitted.
        assert_eq!(
            unsafe { virt_input_last_error(std::ptr::null_mut(), 0) },
            18
        );
        let mut tiny = [0x55u8; 4];
        // SAFETY: 0-length query does not write to buffer.
        assert_eq!(
            unsafe { virt_input_last_error(tiny.as_mut_ptr().cast(), 0) },
            18
        );
        assert_eq!(tiny, [0x55; 4]);

        // 5-byte buffer holds at most 4 bytes + NUL; byte 4 is inside '本' (bytes 3..6),
        // so truncation must back up to byte 3 ("日") while still returning full length 18.
        let mut buf5 = [0xAAu8; 5];
        // SAFETY: `buf5` is valid for 5 bytes.
        assert_eq!(
            unsafe { virt_input_last_error(buf5.as_mut_ptr().cast(), buf5.len()) },
            18
        );
        let s5 = CStr::from_bytes_until_nul(&buf5).unwrap().to_str().unwrap();
        assert_eq!(s5, "日");

        // 2-byte buffer cannot fit a 3-byte char -> empty NUL-terminated string, full length 18.
        let mut buf2 = [0xAAu8; 2];
        // SAFETY: `buf2` is valid for 2 bytes.
        assert_eq!(
            unsafe { virt_input_last_error(buf2.as_mut_ptr().cast(), buf2.len()) },
            18
        );
        assert_eq!(buf2[0], 0);

        // If TLS slot borrow fails (or TLS is unavailable during thread teardown),
        // `virt_input_last_error` still NUL-terminates the caller's buffer.
        let mut dirty = [0xAAu8; 8];
        let borrowed_len = LAST_ERROR.with(|slot| {
            let _guard = slot.borrow_mut();
            // SAFETY: `dirty` is valid for 8 writable bytes.
            unsafe { virt_input_last_error(dirty.as_mut_ptr().cast(), dirty.len()) }
        });
        assert_eq!(borrowed_len, 0);
        assert_eq!(dirty[0], 0);
    }

    #[test]
    fn get_status_validation_rejects_null_and_unaligned_undersized_buffer() {
        // Null handle returns VIRT_INPUT_ERR_NULL_ARG.
        // SAFETY: Testing explicit null-argument handling.
        assert_eq!(
            unsafe { virt_input_get_status(std::ptr::null_mut(), std::ptr::null_mut()) },
            VIRT_INPUT_ERR_NULL_ARG
        );

        // Null `out_status` returns VIRT_INPUT_ERR_NULL_ARG.
        // SAFETY: Null pointer is explicitly handled by `validate_status_out_ptr`.
        let null_err = unsafe { validate_status_out_ptr(std::ptr::null_mut()) }.unwrap_err();
        assert_eq!(null_err.0, VIRT_INPUT_ERR_NULL_ARG);
        assert!(null_err.1.contains("out_status is null"));

        // Guaranteed 1-byte-aligned (odd address) 4-byte undersized buffer must be rejected via
        // unaligned `struct_size` read without misaligned-pointer UB or reading past byte 4.
        #[repr(align(8))]
        struct Aligned8([u8; 8]);
        let mut backing = Aligned8([0; 8]);
        backing.0[1..5].copy_from_slice(&4u32.to_ne_bytes());
        #[allow(clippy::cast_ptr_alignment)]
        let small_ptr = backing.0[1..5].as_mut_ptr().cast::<VirtInputCStatus>();
        assert_ne!((small_ptr as usize) & 1, 0);
        // SAFETY: Leading 4 bytes (`struct_size`) are initialized; `validate_status_out_ptr`
        // performs an unaligned 4-byte read and rejects before touching remaining fields.
        let small_err = unsafe { validate_status_out_ptr(small_ptr) }.unwrap_err();
        assert_eq!(small_err.0, VIRT_INPUT_ERR_INVALID_ARG);
        assert!(small_err.1.contains("struct_size mismatch"));

        // Properly sized struct passes validation.
        let mut ok_status = VirtInputCStatus {
            struct_size: size_of::<VirtInputCStatus>() as u32,
            ..Default::default()
        };
        // SAFETY: Valid initialized `VirtInputCStatus`.
        assert_eq!(
            unsafe { validate_status_out_ptr(&mut ok_status) }.unwrap(),
            size_of::<VirtInputCStatus>() as u32
        );
    }
}
