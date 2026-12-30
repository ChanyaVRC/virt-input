//! Configurable Anti-Cheat Auto-Detection Guard.
//!
//! Default policy ([`AntiCheatPolicy::Strict`]) enforces all 4 layers (target folder, loaded target
//! modules, running processes, and running Windows services) before `OpenProcess` is ever called.

use crate::win32;
use std::path::{Path, PathBuf};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Substring anti-cheat indicators matched case-insensitively.
const ANTICHEAT_SUBSTR_INDICATORS: &[(&str, &str)] = &[
    ("easyanticheat", "EasyAntiCheat"),
    ("eac_launcher", "EasyAntiCheat"),
    ("start_protected_game", "EasyAntiCheat"),
    ("battleye", "BattlEye"),
    ("beservice", "BEService"),
    ("bedaisy", "BattlEye"),
    ("beclient", "BattlEye"),
    ("riotvanguard", "Vanguard"),
    ("gameguard", "GameGuard"),
    ("gamemon", "GameGuard"),
    ("nprotect", "nProtect"),
    ("npggnt", "nProtect"),
    ("xigncode", "XIGNCODE"),
    ("xhunter1", "XIGNCODE"),
    ("wellbia", "XIGNCODE"),
    ("mhyprot", "mhyprot"),
    ("mhyprotect", "mhyprot"),
    ("hoyokprotect", "HoYoKProtect"),
    ("faceit", "FACEIT"),
    ("ricochet", "RICOCHET"),
    ("randgrid", "RICOCHET"),
    ("denuvoanticheat", "DenuvoAntiCheat"),
    ("denuvo-anti-cheat", "DenuvoAntiCheat"),
    ("denuvo_anti_cheat", "DenuvoAntiCheat"),
    ("blackcipher", "NexonGameSecurity"),
    ("punkbuster", "PunkBuster"),
    ("pnkbstr", "PunkBuster"),
    ("anticheatexpert", "AntiCheatExpert"),
    ("ace-guard", "AntiCheatExpert"),
    ("sguard64", "AntiCheatExpert"),
    ("sguardsvc", "AntiCheatExpert"),
    ("equ8", "EQU8"),
];

/// Exact stem / service-name indicators to avoid false positives on short tokens (`vgk`/`vgc`).
const ANTICHEAT_EXACT_STEMS: &[(&str, &str)] =
    &[("vgk", "Vanguard(vgk)"), ("vgc", "Vanguard(vgc)")];

/// Active session Windows anti-cheat services probed for `SERVICE_RUNNING`.
pub(crate) const ANTICHEAT_SERVICE_NAMES: &[&str] = &[
    "EasyAntiCheat",
    "EasyAntiCheat_EOS",
    "BEService",
    "BEDaisy",
    "vgc",
    "FACEIT",
    "FACEITService",
    "HoYoKProtect",
    "mhyprot2",
    "mhyprot3",
    "xhunter1",
    "PnkBstrA",
    "PnkBstrB",
    "AntiCheatExpert Service",
    "AntiCheatExpert Protection",
    "Denuvo Anti-Cheat",
];

/// Controls which anti-cheat probe layers run prior to DLL injection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum AntiCheatPolicy {
    /// Strict default: scans target folder (depth 3), target modules, all running processes,
    /// and all running Windows anti-cheat services.
    #[default]
    Strict,
    /// Scans only the target executable's directory and loaded modules (suitable for non-game
    /// desktop automation when unrelated background services may exist on the host).
    TargetOnly,
    /// Fine-grained custom policy.
    Custom {
        scan_target_dir: bool,
        scan_target_modules: bool,
        scan_running_processes: bool,
        scan_running_services: bool,
        extra_indicators: Vec<String>,
        ignored_indicators: Vec<String>,
    },
    /// Disables anti-cheat probing (for controlled synthetic test harnesses only).
    Disabled,
}

/// Specific anti-cheat trace detected before DLL injection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct AntiCheatFinding {
    pub source: String,
    pub indicator: String,
    pub detail: String,
}

impl AntiCheatFinding {
    /// Returns a machine-readable refusal reason (`anticheat_detected:<indicator>:<source>:<detail>`).
    pub fn to_block_reason(&self) -> String {
        format!(
            "anticheat_detected:{}:{}:{}",
            self.indicator, self.source, self.detail
        )
    }
}

impl std::fmt::Display for AntiCheatFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}: {})", self.indicator, self.source, self.detail)
    }
}

impl std::error::Error for AntiCheatFinding {}

/// Checks a single filename, process name, module name, or service name against known indicators.
pub fn match_anticheat_name(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    for &(needle, label) in ANTICHEAT_SUBSTR_INDICATORS {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    let stem = lower
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&lower)
        .split('.')
        .next()
        .unwrap_or(&lower);
    for &(exact, label) in ANTICHEAT_EXACT_STEMS {
        if stem == exact || lower == exact {
            return Some(label);
        }
    }
    None
}

fn match_with_custom(raw: &str, extra: &[String], ignored: &[String]) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if let Some(label) = match_anticheat_name(raw) {
        let label_lower = label.to_ascii_lowercase();
        if !ignored.iter().any(|ig| {
            ig.trim().eq_ignore_ascii_case(&label_lower) || ig.trim().eq_ignore_ascii_case(&lower)
        }) {
            return Some(label.to_string());
        }
    }
    for custom in extra {
        let needle = custom.trim().to_ascii_lowercase();
        if !needle.is_empty() && lower.contains(&needle) {
            return Some(format!("Custom({custom})"));
        }
    }
    None
}

/// Recursively scans `dir` up to `max_depth` for any anti-cheat file or folder trace.
pub fn scan_dir_for_anticheat(dir: &Path, max_depth: usize) -> Option<AntiCheatFinding> {
    scan_dir_inner(dir, 0, max_depth, &[], &[])
}

fn scan_dir_inner(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    extra: &[String],
    ignored: &[String],
) -> Option<AntiCheatFinding> {
    if depth > max_depth {
        return None;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return None;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(label) = match_with_custom(&name, extra, ignored) {
            return Some(AntiCheatFinding {
                source: "game_dir".to_string(),
                indicator: label,
                detail: name,
            });
        }
        if depth < max_depth
            && entry.file_type().is_ok_and(|ft| ft.is_dir())
            && let Some(found) = scan_dir_inner(&entry.path(), depth + 1, max_depth, extra, ignored)
        {
            return Some(found);
        }
    }
    None
}

/// Pure, testable evaluator across all 4 anti-cheat probe inputs using the strict built-in list.
pub fn evaluate_anticheat_probes(
    target_dir: Option<&Path>,
    running_procs: &[String],
    target_modules: &[String],
    running_services: &[String],
) -> Result<(), AntiCheatFinding> {
    evaluate_anticheat_probes_with_policy(
        &AntiCheatPolicy::Strict,
        target_dir,
        running_procs,
        target_modules,
        running_services,
    )
}

/// Pure, testable evaluator across all probe inputs respecting `policy`.
pub fn evaluate_anticheat_probes_with_policy(
    policy: &AntiCheatPolicy,
    target_dir: Option<&Path>,
    running_procs: &[String],
    target_modules: &[String],
    running_services: &[String],
) -> Result<(), AntiCheatFinding> {
    let (scan_dir, scan_mods, scan_procs, scan_svcs, extra, ignored): (
        bool,
        bool,
        bool,
        bool,
        &[String],
        &[String],
    ) = match policy {
        AntiCheatPolicy::Disabled => return Ok(()),
        AntiCheatPolicy::Strict => (true, true, true, true, &[], &[]),
        AntiCheatPolicy::TargetOnly => (true, true, false, false, &[], &[]),
        AntiCheatPolicy::Custom {
            scan_target_dir,
            scan_target_modules,
            scan_running_processes,
            scan_running_services,
            extra_indicators,
            ignored_indicators,
        } => (
            *scan_target_dir,
            *scan_target_modules,
            *scan_running_processes,
            *scan_running_services,
            extra_indicators.as_slice(),
            ignored_indicators.as_slice(),
        ),
    };

    if scan_dir
        && let Some(dir) = target_dir
        && let Some(found) = scan_dir_inner(dir, 0, 3, extra, ignored)
    {
        return Err(found);
    }
    if scan_mods {
        for m in target_modules {
            if let Some(label) = match_with_custom(m, extra, ignored) {
                return Err(AntiCheatFinding {
                    source: "target_module".to_string(),
                    indicator: label,
                    detail: m.clone(),
                });
            }
        }
    }
    if scan_procs {
        for p in running_procs {
            if let Some(label) = match_with_custom(p, extra, ignored) {
                return Err(AntiCheatFinding {
                    source: "running_process".to_string(),
                    indicator: label,
                    detail: p.clone(),
                });
            }
        }
    }
    if scan_svcs {
        for s in running_services {
            if let Some(label) = match_with_custom(s, extra, ignored) {
                return Err(AntiCheatFinding {
                    source: "running_service".to_string(),
                    indicator: label,
                    detail: s.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Runs the live OS anti-cheat guard for `exe_path` and `pid` under `policy`.
pub fn check_anticheat_guard(
    policy: &AntiCheatPolicy,
    exe_path: Option<&Path>,
    pid: u32,
) -> Result<(), AntiCheatFinding> {
    if matches!(policy, AntiCheatPolicy::Disabled) {
        return Ok(());
    }
    let resolved_exe = exe_path
        .map(PathBuf::from)
        .or_else(|| win32::query_process_image_path(pid));
    let target_dir = resolved_exe.as_deref().and_then(Path::parent);
    let need_procs = matches!(
        policy,
        AntiCheatPolicy::Strict
            | AntiCheatPolicy::Custom {
                scan_running_processes: true,
                ..
            }
    );
    let need_svcs = matches!(
        policy,
        AntiCheatPolicy::Strict
            | AntiCheatPolicy::Custom {
                scan_running_services: true,
                ..
            }
    );
    let need_mods = matches!(
        policy,
        AntiCheatPolicy::Strict
            | AntiCheatPolicy::TargetOnly
            | AntiCheatPolicy::Custom {
                scan_target_modules: true,
                ..
            }
    );
    let running_procs = if need_procs {
        win32::enumerate_running_process_names()
    } else {
        Vec::new()
    };
    let target_modules = if need_mods {
        win32::enumerate_process_module_names(pid)
    } else {
        Vec::new()
    };
    let running_services = if need_svcs {
        win32::enumerate_running_anticheat_services()
    } else {
        Vec::new()
    };
    evaluate_anticheat_probes_with_policy(
        policy,
        target_dir,
        &running_procs,
        &target_modules,
        &running_services,
    )
}
