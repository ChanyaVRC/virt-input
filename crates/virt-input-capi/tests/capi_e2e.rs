//! Real-process hidden-window E2E test for `virt-input-capi` (`extern "C"` FFI boundary).
//!
//! Spawns a strictly hidden off-screen Win32 target window (`CREATE_NO_WINDOW`, no `WS_VISIBLE`)
//! and drives click, UTF-8 Japanese+emoji text, isolated XInput state+vibration, error boundaries,
//! and clean detach entirely through `virt-input-capi` C-ABI functions.

#![cfg(windows)]

mod common;

use common::{TargetProcess, find_matching_hook_dll, run_hidden_child_loop};
use std::ffi::{CStr, CString};
use std::time::{Duration, Instant};
use virt_input_capi::*;
use virt_input_host::{GAMEPAD_BTN_B, GAMEPAD_BTN_X, protocol::HOOK_MASK_XINPUT};

const CHILD_ENV_KEY: &str = "VIRT_INPUT_CAPI_E2E_CHILD";

#[test]
fn hidden_capi_target_child() {
    if std::env::var(CHILD_ENV_KEY).as_deref() == Ok("1") {
        run_hidden_child_loop(
            "VirtInputCapiE2EWnd",
            "VirtInputCapiE2ETarget",
            -22_000,
            -22_000,
        );
    }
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
    let mut target = TargetProcess::spawn("hidden_capi_target_child", CHILD_ENV_KEY);

    let dll_cstr = CString::new(find_matching_hook_dll().to_str().expect("utf8 dll path"))
        .expect("CString dll path");
    let mut opts = virt_input_default_attach_options(target.pid, target.hwnd as usize as u64);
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
    assert_eq!(st.pid, target.pid);
    assert_eq!(st.hwnd, target.hwnd as usize as u64);

    // 2. Click & UTF-8 Japanese+emoji text (explicit length + VIRT_INPUT_NUL_TERMINATED)
    // SAFETY: Valid handle.
    assert_eq!(
        unsafe { virt_input_send_mouse_click(handle, 160, 110, VIRT_INPUT_BTN_LEFT) },
        VIRT_INPUT_OK
    );
    let prefix = "CAPI日本語";
    // SAFETY: Valid handle and UTF-8 slice pointer/length.
    assert_eq!(
        unsafe { virt_input_send_text_utf8(handle, prefix.as_ptr().cast(), prefix.len()) },
        VIRT_INPUT_OK
    );
    let suffix = c"😀";
    // SAFETY: Valid handle and NUL-terminated UTF-8 C string.
    assert_eq!(
        unsafe { virt_input_send_text_utf8(handle, suffix.as_ptr(), VIRT_INPUT_NUL_TERMINATED) },
        VIRT_INPUT_OK
    );

    // 3. Error boundary checks: invalid UTF-8, text_len > isize::MAX, and out-of-range gamepad slot
    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x80];
    // SAFETY: Valid handle and byte slice pointer/length.
    assert_eq!(
        unsafe { virt_input_send_text_utf8(handle, bad_utf8.as_ptr().cast(), bad_utf8.len()) },
        VIRT_INPUT_ERR_INVALID_UTF8
    );
    assert!(read_last_error().contains("UTF-8"));

    // SAFETY: Valid handle; `usize::MAX - 1` exceeds `isize::MAX` and is rejected before reading.
    assert_eq!(
        unsafe { virt_input_send_text_utf8(handle, suffix.as_ptr(), usize::MAX - 1) },
        VIRT_INPUT_ERR_INVALID_ARG
    );
    assert!(read_last_error().contains("isize::MAX"));

    let bad_gp = VirtInputGamepadState::default();
    // SAFETY: Valid handle and stack struct.
    assert_eq!(
        unsafe { virt_input_set_gamepad_state(handle, 9, &bad_gp) },
        VIRT_INPUT_ERR_RUNTIME
    );
    assert!(read_last_error().contains("invalid XInput controller user_index"));

    // Status pointer error guards: null `out_status` and 1-byte-aligned undersized `[u8; 4]`.
    // SAFETY: Valid handle; testing explicit null `out_status` rejection.
    assert_eq!(
        unsafe { virt_input_get_status(handle, std::ptr::null_mut()) },
        VIRT_INPUT_ERR_NULL_ARG
    );
    assert!(read_last_error().contains("out_status is null"));

    #[repr(align(8))]
    struct Aligned8([u8; 8]);
    let mut backing = Aligned8([0; 8]);
    backing.0[1..5].copy_from_slice(&4u32.to_ne_bytes());
    #[allow(clippy::cast_ptr_alignment)]
    let small_status_ptr = backing.0[1..5].as_mut_ptr().cast::<VirtInputCStatus>();
    assert_ne!((small_status_ptr as usize) & 1, 0);
    // SAFETY: Valid handle; leading 4 bytes of `small_status_ptr` hold `struct_size = 4`, which
    // `virt_input_get_status` reads unaligned and rejects with `VIRT_INPUT_ERR_INVALID_ARG`.
    assert_eq!(
        unsafe { virt_input_get_status(handle, small_status_ptr) },
        VIRT_INPUT_ERR_INVALID_ARG
    );
    assert!(read_last_error().contains("struct_size mismatch"));

    // 4. Load XInput inside target, wait for HOOK_MASK_XINPUT, test state + vibration via C-ABI
    target.send("LOAD_XINPUT");

    assert!(
        target
            .wait_for(Duration::from_secs(3), |l| l == "RESP XINPUT_LOAD ok=1")
            .is_some(),
        "target failed to load XInput"
    );
    assert!(
        target
            .wait_for(Duration::from_secs(3), |l| {
                l == "EVT LBUTTONDOWN cx=160 cy=110"
            })
            .is_some(),
        "target missed CAPI click; observed={:?}",
        target.observed
    );

    let expected_text = "CAPI日本語😀";
    let received_text = target.wait_for_text(expected_text, Duration::from_secs(3));
    assert_eq!(
        received_text, expected_text,
        "CAPI Unicode text mismatch; observed={:?}",
        target.observed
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

    target.send("QUERY_XINPUT 0");
    target.send("SET_XINPUT_VIB 0 22222 33333");

    let x_resp = target
        .wait_for(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT user=0 ")
        })
        .unwrap_or_else(|| panic!("missing RESP XINPUT; observed={:?}", target.observed));
    let expected_btns = format!("btns=0x{:04X}", gp.buttons);
    assert!(
        x_resp.contains("rc=0 ")
            && x_resp.contains(&expected_btns)
            && x_resp.contains("lt=77 rt=188 lx=-8000 ly=9000 rx=-15000 ry=15000"),
        "unexpected XInput state via CAPI: {x_resp}"
    );
    assert!(
        target
            .wait_for(Duration::from_secs(3), |l| {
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

    let t_status = target.wait_exit();
    assert!(t_status.success(), "target exited with {t_status}");
}
