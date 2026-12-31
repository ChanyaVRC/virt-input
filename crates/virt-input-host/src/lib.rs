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
    AntiCheatFinding, AntiCheatPolicy, evaluate_anticheat_probes, match_anticheat_name,
};
pub use session::{VirtInputSession, build_mouse_click_sequence, build_mouse_drag_sequence};
pub use virt_input_protocol as protocol;
pub use virt_input_protocol::{
    GAMEPAD_BTN_A, GAMEPAD_BTN_B, GAMEPAD_BTN_BACK, GAMEPAD_BTN_DPAD_DOWN, GAMEPAD_BTN_DPAD_LEFT,
    GAMEPAD_BTN_DPAD_RIGHT, GAMEPAD_BTN_DPAD_UP, GAMEPAD_BTN_GUIDE, GAMEPAD_BTN_LEFT_SHOULDER,
    GAMEPAD_BTN_LEFT_THUMB, GAMEPAD_BTN_RIGHT_SHOULDER, GAMEPAD_BTN_RIGHT_THUMB, GAMEPAD_BTN_START,
    GAMEPAD_BTN_X, GAMEPAD_BTN_Y, GamepadState, GamepadVibration, XUSER_MAX_COUNT,
};
pub use win32::{detect_process_arch, resolve_dll_path, resolve_dll_path_x86};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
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
            "npggsvc",
            "XIGNCODE3",
            "mhyprot2.sys",
            "HoYoKProtect.sys",
            "FACEITService.exe",
            "ricochet_driver.sys",
            "Randgrid",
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

        // Verify every probed kernel/driver service name is matched by `match_anticheat_name`
        // (prevents space/separator mismatches like `"Denuvo Anti-Cheat"`).
        assert_eq!(
            guard::ANTICHEAT_SERVICE_NAMES.len(),
            19,
            "unexpected ANTICHEAT_SERVICE_NAMES length"
        );
        for required_svc in ["vgk", "Randgrid", "npggsvc", "Denuvo Anti-Cheat"] {
            assert!(
                guard::ANTICHEAT_SERVICE_NAMES.contains(&required_svc),
                "ANTICHEAT_SERVICE_NAMES must contain '{required_svc}'"
            );
        }
        for &svc in guard::ANTICHEAT_SERVICE_NAMES {
            assert!(
                match_anticheat_name(svc).is_some(),
                "match_anticheat_name must match probed service '{svc}'"
            );
        }

        // Bare exe_path (no parent directory) must match directly before walking parent() or
        // opening/enumerating target modules in both pre-open and target-only guard checks.
        let bare_path = Path::new("start_protected_game.exe");
        let pre_err =
            guard::check_anticheat_pre_open(&AntiCheatPolicy::TargetOnly, Some(bare_path))
                .expect_err("bare anti-cheat exe_path must be blocked pre-open");
        assert_eq!(pre_err.source, "target_exe");
        assert_eq!(pre_err.indicator, "EasyAntiCheat");
        let target_err =
            guard::check_anticheat_target_only(&AntiCheatPolicy::TargetOnly, Some(bare_path), 0)
                .expect_err("bare anti-cheat exe_path must be blocked target-only");
        assert_eq!(target_err.source, "target_exe");
        assert_eq!(target_err.indicator, "EasyAntiCheat");
        assert!(
            guard::check_anticheat_pre_open(&AntiCheatPolicy::Disabled, Some(bare_path)).is_ok()
        );
        assert!(
            guard::check_anticheat_target_only(&AntiCheatPolicy::Disabled, Some(bare_path), 0)
                .is_ok()
        );

        // Strict policy blocks running service/process
        assert!(evaluate_anticheat_probes(None, &["BEService.exe".into()], &[], &[]).is_err());
        // TargetOnly policy ignores unrelated host services/processes, but still blocks target modules!
        assert!(
            guard::evaluate_anticheat_probes_with_policy(
                &AntiCheatPolicy::TargetOnly,
                None,
                &["BEService.exe".into()],
                &["user32.dll".into()],
                &["vgc".into()],
            )
            .is_ok()
        );
        assert!(
            guard::evaluate_anticheat_probes_with_policy(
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
            guard::evaluate_anticheat_probes_with_policy(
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

        // Extreme i32 coordinates must interpolate via f64 without overflow or wraparound.
        let drag_extreme = build_mouse_drag_sequence(
            i32::MIN,
            i32::MAX,
            i32::MAX,
            i32::MIN,
            MouseButton::Left,
            CoordSpace::Screen,
            TimingProfile::DesktopUi,
        );
        assert_eq!(drag_extreme.len(), 9);
        assert_eq!(drag_extreme[0].0.arg0, i32::MIN);
        assert_eq!(drag_extreme[0].0.arg1, i32::MAX);
        assert_eq!(drag_extreme.last().expect("up").0.arg0, i32::MAX);
        assert_eq!(drag_extreme.last().expect("up").0.arg1, i32::MIN);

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

        // Right-side modifiers in `build_mouse_click_sequence` must match `key_scan_and_ext`.
        let click_ext = build_mouse_click_sequence(
            100,
            200,
            MouseButton::Right,
            &[0xA3, 0xA1],
            CoordSpace::Client,
            TimingProfile::Instant,
        );
        assert_eq!(click_ext.len(), 7);
        assert_eq!(
            (
                click_ext[0].0.arg0,
                click_ext[0].0.arg1,
                click_ext[0].0.arg2
            ),
            (0xA3, 0x1D, 1)
        );
        assert_eq!(
            (
                click_ext[1].0.arg0,
                click_ext[1].0.arg1,
                click_ext[1].0.arg2
            ),
            (0xA1, 0x36, 0)
        );
        assert_eq!(
            (
                click_ext[5].0.arg0,
                click_ext[5].0.arg1,
                click_ext[5].0.arg2
            ),
            (0xA1, 0x36, 0)
        );
        assert_eq!(
            (
                click_ext[6].0.arg0,
                click_ext[6].0.arg1,
                click_ext[6].0.arg2
            ),
            (0xA3, 0x1D, 1)
        );
    }

    #[test]
    fn wheel_delta_clamps_to_i16_and_verbatim_unc_prefix_normalizes() {
        assert_eq!(session::clamp_wheel_delta(1), 120);
        assert_eq!(session::clamp_wheel_delta(-2), -240);
        assert_eq!(session::clamp_wheel_delta(300), i32::from(i16::MAX));
        assert_eq!(session::clamp_wheel_delta(-300), i32::from(i16::MIN));
        assert_eq!(session::clamp_wheel_delta(i32::MAX), i32::from(i16::MAX));
        assert_eq!(session::clamp_wheel_delta(i32::MIN), i32::from(i16::MIN));

        assert_eq!(
            win32::strip_win32_verbatim_prefix(r"\\?\UNC\fileserver\share\virt_input_hook.dll"),
            r"\\fileserver\share\virt_input_hook.dll"
        );
        assert_eq!(
            win32::strip_win32_verbatim_prefix(r"\\?\C:\dir\virt_input_hook.dll"),
            r"C:\dir\virt_input_hook.dll"
        );
        assert_eq!(
            win32::strip_win32_verbatim_prefix(r"\\?\日本語\virt_input_hook.dll"),
            r"日本語\virt_input_hook.dll"
        );
        assert_eq!(
            win32::strip_win32_verbatim_prefix(r"C:\plain\virt_input_hook.dll"),
            r"C:\plain\virt_input_hook.dll"
        );
    }

    #[test]
    fn resolve_dll_path_fails_immediately_on_missing_explicit_and_rejects_non_pe() {
        let missing = std::env::temp_dir().join("virt_input_definitely_missing_hook_12345.dll");
        let _ = std::fs::remove_file(&missing);

        let err = resolve_dll_path(Some(&missing)).expect_err("missing explicit x64 path");
        assert_eq!(
            err,
            VirtInputError::DllNotFound {
                searched: vec![missing.to_string_lossy().into_owned()],
            }
        );

        let err_x86 = resolve_dll_path_x86(Some(&missing)).expect_err("missing explicit x86 path");
        assert_eq!(
            err_x86,
            VirtInputError::DllNotFound {
                searched: vec![missing.to_string_lossy().into_owned()],
            }
        );

        let bad_pe =
            std::env::temp_dir().join(format!("virt_input_non_pe_{}.bin", std::process::id()));
        std::fs::write(&bad_pe, b"NOT_A_PE_HEADER_1234567890").expect("write non-pe temp file");
        assert_eq!(win32::pe_file_arch(&bad_pe), None);
        let _ = std::fs::remove_file(&bad_pe);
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
        let events = session::encode_unicode_text_events(sample);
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
    fn pe32_export_parser_handles_near_end_names_rejects_forwarded_and_detects_arch() {
        // Synthesize a minimal in-memory PE32 (0x010B) image whose export name sits at the
        // very end of the buffer (within 64 bytes of image end) and includes a forwarded export.
        let mut img = vec![0u8; 0x520];
        img[0] = b'M';
        img[1] = b'Z';
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x80 + 24..0x80 + 26].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32 magic
        img[0x80 + 116..0x80 + 120].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        img[0x80 + 120..0x80 + 124].copy_from_slice(&0x200u32.to_le_bytes()); // Export dir RVA
        img[0x80 + 124..0x80 + 128].copy_from_slice(&0x100u32.to_le_bytes()); // Export dir Size (0x200..0x300)

        // Export directory at 0x200
        img[0x200 + 20..0x200 + 24].copy_from_slice(&4u32.to_le_bytes()); // NumberOfFunctions = 4
        img[0x200 + 24..0x200 + 28].copy_from_slice(&4u32.to_le_bytes()); // NumberOfNames = 4
        img[0x200 + 28..0x200 + 32].copy_from_slice(&0x300u32.to_le_bytes()); // AddressOfFunctions
        img[0x200 + 32..0x200 + 36].copy_from_slice(&0x320u32.to_le_bytes()); // AddressOfNames
        img[0x200 + 36..0x200 + 40].copy_from_slice(&0x340u32.to_le_bytes()); // AddressOfNameOrdinals

        // Functions table at 0x300 (ord 0..4); RVAs must stay inside image_size (0x520)
        img[0x300..0x304].copy_from_slice(&0x410u32.to_le_bytes()); // ord 0 -> LoadLibraryA
        img[0x304..0x308].copy_from_slice(&0x250u32.to_le_bytes()); // ord 1 -> forwarded (inside 0x200..0x300!)
        img[0x308..0x30C].copy_from_slice(&0x430u32.to_le_bytes()); // ord 2 -> LoadLibraryW
        img[0x30C..0x310].copy_from_slice(&0x450u32.to_le_bytes()); // ord 3 -> VirtualFree

        // Forwarded ASCII target string inside Export Directory (0x250)
        img[0x250..0x265].copy_from_slice(b"KERNELBASE.FwdExport\0");

        // Sorted export names: place "VirtualFree\0" at the very tail of the image (0x514..0x520,
        // only 12 bytes before image_size) so an unclamped 64-byte read would fail!
        img[0x480..0x48B].copy_from_slice(b"FwdExportA\0");
        img[0x4A0..0x4AD].copy_from_slice(b"LoadLibraryA\0");
        img[0x4C0..0x4CD].copy_from_slice(b"LoadLibraryW\0");
        img[0x514..0x520].copy_from_slice(b"VirtualFree\0");

        img[0x320..0x324].copy_from_slice(&0x480u32.to_le_bytes());
        img[0x324..0x328].copy_from_slice(&0x4A0u32.to_le_bytes());
        img[0x328..0x32C].copy_from_slice(&0x4C0u32.to_le_bytes());
        img[0x32C..0x330].copy_from_slice(&0x514u32.to_le_bytes());

        img[0x340..0x342].copy_from_slice(&1u16.to_le_bytes()); // FwdExportA -> ord 1 (forwarded)
        img[0x342..0x344].copy_from_slice(&0u16.to_le_bytes()); // LoadLibraryA -> ord 0 -> 0x410
        img[0x344..0x346].copy_from_slice(&2u16.to_le_bytes()); // LoadLibraryW -> ord 2 -> 0x430
        img[0x346..0x348].copy_from_slice(&3u16.to_le_bytes()); // VirtualFree -> ord 3 -> 0x450

        let reader = |rva: usize, buf: &mut [u8]| -> bool {
            if let Some(end) = rva.checked_add(buf.len())
                && end <= img.len()
            {
                buf.copy_from_slice(&img[rva..end]);
                true
            } else {
                false
            }
        };
        assert_eq!(
            win32::find_pe32_export_rva(reader, img.len(), "LoadLibraryW"),
            Some(0x430)
        );
        assert_eq!(
            win32::find_pe32_export_rva(reader, img.len(), "LoadLibraryA"),
            Some(0x410)
        );
        // Near-end export name succeeds without partial-copy failure.
        assert_eq!(
            win32::find_pe32_export_rva(reader, img.len(), "VirtualFree"),
            Some(0x450)
        );
        // Forwarded export inside export_rva..export_rva+export_size must be rejected!
        assert_eq!(
            win32::find_pe32_export_rva(reader, img.len(), "FwdExportA"),
            None
        );
        assert_eq!(
            win32::find_pe32_export_rva(reader, img.len(), "MissingExport"),
            None
        );

        #[cfg(windows)]
        {
            let self_arch = detect_process_arch(std::process::id()).expect("self arch");
            #[cfg(target_pointer_width = "64")]
            assert_eq!(self_arch, ProcessArch::X64);
            #[cfg(target_pointer_width = "32")]
            assert_eq!(self_arch, ProcessArch::X86);
        }
    }

    #[test]
    fn scan_dir_for_anticheat_uses_bfs_so_root_indicators_beat_deep_asset_cap() {
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let root = TempDirGuard(
            std::env::temp_dir().join(format!("virt_input_bfs_cap_test_{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&root.0);
        let assets = root.0.join("000_assets");
        let deep_sub = assets.join("sub");
        let eac_root = root.0.join("zzz_EasyAntiCheat");
        std::fs::create_dir_all(&deep_sub).expect("create 000_assets/sub");
        std::fs::create_dir_all(&eac_root).expect("create zzz_EasyAntiCheat");

        // Populate 2,050 clean files inside depth-1 `000_assets/` (> MAX_DIR_SCAN_ENTRIES = 2,000).
        for i in 0..2_050usize {
            std::fs::write(assets.join(format!("f{i:04}.dat")), b"").expect("write asset stub");
        }

        // BFS must inspect depth-0 `zzz_EasyAntiCheat` BEFORE descending into `000_assets/`.
        let found = guard::scan_dir_for_anticheat(&root.0, 3)
            .expect("BFS must find root-level EasyAntiCheat despite >2,000 files in 000_assets");
        assert_eq!(found.source, "game_dir");
        assert_eq!(found.indicator, "EasyAntiCheat");

        // Remove the root indicator and place one at depth 2 beyond the 2,000-entry budget:
        // BFS must still enforce the 2,000-entry cap (all 2,050+ depth-1 entries precede depth 2).
        std::fs::remove_dir_all(&eac_root).expect("remove root EasyAntiCheat");
        std::fs::write(deep_sub.join("EasyAntiCheat.dll"), b"").expect("write deep indicator");
        assert!(
            guard::scan_dir_for_anticheat(&root.0, 3).is_none(),
            "scan_dir_for_anticheat must enforce MAX_DIR_SCAN_ENTRIES cap"
        );
    }

    #[test]
    fn active_pid_claim_rejects_case_insensitive_duplicates_and_cleans_up_on_drop() {
        let test_pid = 0x7FFF_1234;
        let claim1 = session::ActivePidClaim::try_acquire(test_pid, "VirtInputClaimTest")
            .expect("initial claim must succeed");

        assert!(matches!(
            session::ActivePidClaim::try_acquire(test_pid, "VirtInputClaimTest"),
            Err(VirtInputError::ShmCreationFailed(_))
        ));
        assert!(matches!(
            session::ActivePidClaim::try_acquire(test_pid, "virtinputclaimtest"),
            Err(VirtInputError::ShmCreationFailed(_))
        ));

        let other_prefix = session::ActivePidClaim::try_acquire(test_pid, "OtherPrefixTest")
            .expect("distinct prefix on same PID must succeed");
        drop(other_prefix);

        drop(claim1);
        let mut claim2 = session::ActivePidClaim::try_acquire(test_pid, "VIRTINPUTCLAIMTEST")
            .expect("re-acquire after Drop must succeed");
        claim2.disarm();
        drop(claim2);
        assert!(matches!(
            session::ActivePidClaim::try_acquire(test_pid, "virtinputclaimtest"),
            Err(VirtInputError::ShmCreationFailed(_))
        ));
        session::release_active_pid(test_pid, "VirtInputClaimTest");
        let _claim3 = session::ActivePidClaim::try_acquire(test_pid, "VirtInputClaimTest")
            .expect("re-acquire after release_active_pid must succeed");
    }

    #[test]
    fn pe_file_arch_validates_coff_machine_and_rejects_arm64() {
        struct TempFileGuard(std::path::PathBuf);
        impl Drop for TempFileGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let write_pe = |tag: &str, machine: u16, opt_magic: u16| -> TempFileGuard {
            let mut img = vec![0u8; 0xA0];
            img[0] = b'M';
            img[1] = b'Z';
            img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
            img[0x80..0x84].copy_from_slice(b"PE\0\0");
            img[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
            img[0x80 + 24..0x80 + 26].copy_from_slice(&opt_magic.to_le_bytes());
            let path = std::env::temp_dir().join(format!(
                "virt_input_pe_arch_{}_{}.dll",
                tag,
                std::process::id()
            ));
            std::fs::write(&path, &img).expect("write synthetic PE");
            TempFileGuard(path)
        };

        let x86 = write_pe("x86", 0x014C, 0x010B);
        let x64 = write_pe("x64", 0x8664, 0x020B);
        let arm64 = write_pe("arm64", 0xAA64, 0x020B);
        let armnt = write_pe("armnt", 0x01C4, 0x010B);
        let mismatch = write_pe("mismatch", 0x014C, 0x020B);

        assert_eq!(win32::pe_file_arch(&x86.0), Some(ProcessArch::X86));
        assert_eq!(win32::pe_file_arch(&x64.0), Some(ProcessArch::X64));
        assert_eq!(win32::pe_file_arch(&arm64.0), None);
        assert_eq!(win32::pe_file_arch(&armnt.0), None);
        assert_eq!(win32::pe_file_arch(&mismatch.0), None);
    }
}
