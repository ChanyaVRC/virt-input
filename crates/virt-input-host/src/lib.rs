//! Generic host-side controller, configurable anti-cheat guard, and injector for isolated virtual
//! input (`virt-input-hook`).
//!
//! Zero application-specific dependencies: reusable from any Windows automation tool, game runner,
//! test harness, or agent runtime.

pub mod config;
pub mod error;
pub mod guard;
pub mod session;
pub mod win32;

pub use config::{
    AttachConfig, AudioTapConfig, CoordSpace, DEFAULT_HOOK_DLL_NAME, DEFAULT_HOOK_DLL_X86_NAME,
    MouseButton, ProcessArch, TimingParams, TimingProfile, VirtInputStatus,
};
pub use error::VirtInputError;
pub use guard::{
    AntiCheatFinding, AntiCheatPolicy, check_anticheat_guard, evaluate_anticheat_probes,
    evaluate_anticheat_probes_with_policy, match_anticheat_name, scan_dir_for_anticheat,
};
pub use session::{
    VirtInputSession, build_mouse_click_sequence, build_mouse_drag_sequence,
    encode_unicode_text_events,
};
pub use virt_input_protocol as protocol;
pub use virt_input_protocol::{
    GAMEPAD_BTN_A, GAMEPAD_BTN_B, GAMEPAD_BTN_BACK, GAMEPAD_BTN_DPAD_DOWN, GAMEPAD_BTN_DPAD_LEFT,
    GAMEPAD_BTN_DPAD_RIGHT, GAMEPAD_BTN_DPAD_UP, GAMEPAD_BTN_GUIDE, GAMEPAD_BTN_LEFT_SHOULDER,
    GAMEPAD_BTN_LEFT_THUMB, GAMEPAD_BTN_RIGHT_SHOULDER, GAMEPAD_BTN_RIGHT_THUMB, GAMEPAD_BTN_START,
    GAMEPAD_BTN_X, GAMEPAD_BTN_Y, GamepadState, GamepadVibration, XUSER_MAX_COUNT,
};
pub use win32::{
    detect_process_arch, resolve_dll_path, resolve_dll_path_for_arch, resolve_dll_path_x86,
};

#[cfg(test)]
mod tests {
    use super::*;
    use virt_input_protocol::{
        BTN_LEFT, EVT_FLAG_COORD_CLIENT, EVT_KEY_DOWN, EVT_KEY_UP, EVT_MOUSE_DOWN, EVT_MOUSE_MOVE,
        EVT_MOUSE_UP,
    };

    #[test]
    fn anticheat_guard_blocks_major_signatures_and_respects_policy_modes() {
        for bad in [
            "EasyAntiCheat_EOS.exe",
            "BEService.exe",
            "BattlEye",
            "vgk.sys",
            "vgc.exe",
            "GameGuard.des",
            "nProtect",
            "XIGNCODE3",
            "mhyprot2.sys",
            "HoYoKProtect.sys",
            "FACEITService.exe",
            "ricochet_driver.sys",
            "DenuvoAntiCheat.dll",
        ] {
            assert!(
                match_anticheat_name(bad).is_some(),
                "expected anti-cheat indicator match for '{bad}'"
            );
        }

        for clean in [
            "app.exe",
            "UnityPlayer.dll",
            "steam_api64.dll",
            "svgcache.dat",
            "vgtray.exe",
        ] {
            assert!(
                match_anticheat_name(clean).is_none(),
                "unexpected false positive for '{clean}'"
            );
        }

        // Strict policy blocks running service/process
        assert!(evaluate_anticheat_probes(None, &["BEService.exe".into()], &[], &[]).is_err());
        // TargetOnly policy ignores unrelated host services/processes, but still blocks target modules!
        assert!(
            evaluate_anticheat_probes_with_policy(
                &AntiCheatPolicy::TargetOnly,
                None,
                &["BEService.exe".into()],
                &["user32.dll".into()],
                &["vgc".into()],
            )
            .is_ok()
        );
        assert!(
            evaluate_anticheat_probes_with_policy(
                &AntiCheatPolicy::TargetOnly,
                None,
                &[],
                &["DenuvoAntiCheat.dll".into()],
                &[],
            )
            .is_err()
        );
        // Disabled policy allows controlled synthetic harnesses
        assert!(
            evaluate_anticheat_probes_with_policy(
                &AntiCheatPolicy::Disabled,
                None,
                &["BEService.exe".into()],
                &["DenuvoAntiCheat.dll".into()],
                &["vgc".into()],
            )
            .is_ok()
        );
    }

    #[test]
    fn sequence_builders_respect_coord_space_and_timing_profiles() {
        let drag_instant = build_mouse_drag_sequence(
            10,
            20,
            110,
            220,
            MouseButton::Left,
            CoordSpace::Client,
            TimingProfile::Instant,
        );
        assert_eq!(drag_instant.len(), 4); // hover + down + 1 step + up
        assert!(drag_instant.iter().all(|(_, w)| *w == 0));
        assert!(
            drag_instant
                .iter()
                .all(|(e, _)| (e.flags & EVT_FLAG_COORD_CLIENT) != 0)
        );

        let drag_game = build_mouse_drag_sequence(
            400,
            700,
            800,
            300,
            MouseButton::Left,
            CoordSpace::Screen,
            TimingProfile::GameFrameDefault,
        );
        assert_eq!(drag_game.len(), 13);
        assert_eq!(drag_game[0].0.kind, EVT_MOUSE_MOVE);
        assert_eq!(drag_game[1].0.kind, EVT_MOUSE_DOWN);
        assert_eq!(drag_game[1].0.arg2, BTN_LEFT);
        assert_eq!(drag_game.last().expect("up").0.kind, EVT_MOUSE_UP);

        let click = build_mouse_click_sequence(
            500,
            400,
            MouseButton::Left,
            &[0x11],
            CoordSpace::Screen,
            TimingProfile::GameFrameDefault,
        );
        assert_eq!(click.len(), 5);
        assert_eq!(click[0].0.kind, EVT_KEY_DOWN);
        assert_eq!(click[1].0.kind, EVT_MOUSE_MOVE);
        assert_eq!(click[2].0.kind, EVT_MOUSE_DOWN);
        assert_eq!(click[3].0.kind, EVT_MOUSE_UP);
        assert_eq!(click[4].0.kind, EVT_KEY_UP);
    }

    #[test]
    fn attach_rejects_zero_pid_or_hwnd() {
        let err = VirtInputSession::attach(AttachConfig::new(0, 0x1234))
            .err()
            .expect("zero pid");
        assert_eq!(
            err,
            VirtInputError::InvalidTarget {
                pid: 0,
                hwnd: 0x1234
            }
        );
    }

    #[test]
    fn unicode_text_encoding_preserves_japanese_and_surrogate_pairs_and_config_flags() {
        let sample = "あいう😀テスト";
        let events = encode_unicode_text_events(sample);
        // 3 hiragana + 2 UTF-16 surrogates for 😀 + 3 katakana = 8 UTF-16 code units
        assert_eq!(events.len(), 8);
        let units: Vec<u16> = events.iter().map(|e| e.arg0 as u16).collect();
        assert_eq!(String::from_utf16(&units).unwrap(), sample);

        let mut cfg = AttachConfig::new(100, 200);
        assert!(!cfg.spoof_window_visibility);
        assert!(cfg.route_child_windows);
        assert_eq!(
            cfg.shm_feature_flags(),
            virt_input_protocol::SHM_FLAG_ROUTE_CHILD_WINDOWS
        );
        cfg.spoof_window_visibility = true;
        assert_eq!(
            cfg.shm_feature_flags(),
            virt_input_protocol::SHM_FLAG_ROUTE_CHILD_WINDOWS
                | virt_input_protocol::SHM_FLAG_SPOOF_WINDOW_VISIBILITY
        );

        assert_eq!(session::key_scan_and_ext(0xA1), (0x36, 0));
        assert_eq!(session::key_scan_and_ext(0xA3), (0x1D, 1));
        assert_eq!(session::key_scan_and_ext(0xA5), (0x38, 1));
    }

    #[test]
    fn pe32_export_parser_and_process_arch_detection_work() {
        // Synthesize a minimal in-memory PE32 (0x010B) image with 3 sorted exports.
        let mut img = vec![0u8; 0x600];
        img[0] = b'M';
        img[1] = b'Z';
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x80 + 24..0x80 + 26].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32 magic
        img[0x80 + 120..0x80 + 124].copy_from_slice(&0x200u32.to_le_bytes()); // Export dir RVA

        // Export directory at 0x200
        img[0x200 + 24..0x200 + 28].copy_from_slice(&3u32.to_le_bytes()); // NumberOfNames = 3
        img[0x200 + 28..0x200 + 32].copy_from_slice(&0x300u32.to_le_bytes()); // AddressOfFunctions
        img[0x200 + 32..0x200 + 36].copy_from_slice(&0x320u32.to_le_bytes()); // AddressOfNames
        img[0x200 + 36..0x200 + 40].copy_from_slice(&0x340u32.to_le_bytes()); // AddressOfNameOrdinals

        // Functions table at 0x300 (ord 0..3)
        img[0x300..0x304].copy_from_slice(&0x1111u32.to_le_bytes());
        img[0x304..0x308].copy_from_slice(&0x2222u32.to_le_bytes());
        img[0x308..0x30C].copy_from_slice(&0x3333u32.to_le_bytes());

        // Sorted names at 0x400, 0x420, 0x440
        img[0x400..0x40D].copy_from_slice(b"LoadLibraryA\0");
        img[0x420..0x42D].copy_from_slice(b"LoadLibraryW\0");
        img[0x440..0x44C].copy_from_slice(b"VirtualFree\0");

        img[0x320..0x324].copy_from_slice(&0x400u32.to_le_bytes());
        img[0x324..0x328].copy_from_slice(&0x420u32.to_le_bytes());
        img[0x328..0x32C].copy_from_slice(&0x440u32.to_le_bytes());

        img[0x340..0x342].copy_from_slice(&0u16.to_le_bytes());
        img[0x342..0x344].copy_from_slice(&2u16.to_le_bytes()); // LoadLibraryW -> ordinal 2 -> 0x3333
        img[0x344..0x346].copy_from_slice(&1u16.to_le_bytes());

        let reader = |rva: usize, buf: &mut [u8]| -> bool {
            if rva + buf.len() <= img.len() {
                buf.copy_from_slice(&img[rva..rva + buf.len()]);
                true
            } else {
                false
            }
        };
        assert_eq!(
            win32::find_pe32_export_rva(reader, "LoadLibraryW"),
            Some(0x3333)
        );
        assert_eq!(
            win32::find_pe32_export_rva(reader, "LoadLibraryA"),
            Some(0x1111)
        );
        assert_eq!(win32::find_pe32_export_rva(reader, "MissingExport"), None);

        #[cfg(windows)]
        {
            let self_arch = detect_process_arch(std::process::id()).expect("self arch");
            #[cfg(target_pointer_width = "64")]
            assert_eq!(self_arch, ProcessArch::X64);
            #[cfg(target_pointer_width = "32")]
            assert_eq!(self_arch, ProcessArch::X86);
        }
    }
}
