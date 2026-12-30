//! Configurable Anti-Cheat Auto-Detection Guard.
//!
//! Default policy ([`AntiCheatPolicy::Strict`]) enforces all 4 layers (target exe/folder, loaded
//! target modules, running processes, and running Windows services) with fail-closed probe
//! semantics before DLL injection.

use crate::win32;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Maximum directory entries inspected per anti-cheat folder scan so huge directories
/// (e.g. `System32` or 50k-file game folders) cannot stall attachment.
const MAX_DIR_SCAN_ENTRIES: usize = 2_000;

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
    ("npggsvc", "nProtect"),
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
    ("denuvo anti-cheat", "DenuvoAntiCheat"),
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
    "vgk",
    "vgc",
    "Randgrid",
    "npggsvc",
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
    /// Strict default: scans target exe/folder (depth 3, bounded), target modules, all running
    /// processes, and all running Windows anti-cheat services. Fails closed on probe errors.
    #[default]
    Strict,
    /// Scans only the target executable's filename, directory, and loaded modules (suitable for
    /// non-game desktop automation when unrelated background services may exist on the host).
    /// Fails closed on module-probe errors.
    TargetOnly,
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

    fn probe_error(source: &str, detail: String) -> Self {
        Self {
            source: source.to_string(),
            indicator: "GuardProbeError".to_string(),
            detail,
        }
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

/// Breadth-first scans `dir` up to `max_depth` (bounded to [`MAX_DIR_SCAN_ENTRIES`] entries) for
/// any anti-cheat file or folder trace so root-level indicators are always inspected before deep
/// asset trees can exhaust the entry budget.
pub fn scan_dir_for_anticheat(dir: &Path, max_depth: usize) -> Option<AntiCheatFinding> {
    let mut remaining = MAX_DIR_SCAN_ENTRIES;
    let mut queue = VecDeque::new();
    queue.push_back((dir.to_path_buf(), 0usize));

    while let Some((current_dir, depth)) = queue.pop_front() {
        if depth > max_depth || remaining == 0 {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&current_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if remaining == 0 {
                return None;
            }
            remaining -= 1;

            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(label) = match_anticheat_name(&name) {
                return Some(AntiCheatFinding {
                    source: "game_dir".to_string(),
                    indicator: label.to_string(),
                    detail: name,
                });
            }
            if depth < max_depth && remaining > 0 && entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                queue.push_back((entry.path(), depth + 1));
            }
        }
    }
    None
}

fn match_exe_filename(exe_path: Option<&Path>) -> Result<(), AntiCheatFinding> {
    if let Some(fname) = exe_path.and_then(Path::file_name) {
        let name = fname.to_string_lossy();
        if let Some(label) = match_anticheat_name(&name) {
            return Err(AntiCheatFinding {
                source: "target_exe".to_string(),
                indicator: label.to_string(),
                detail: name.into_owned(),
            });
        }
    }
    Ok(())
}

fn check_names(source: &str, names: &[String]) -> Result<(), AntiCheatFinding> {
    for item in names {
        if let Some(label) = match_anticheat_name(item) {
            return Err(AntiCheatFinding {
                source: source.to_string(),
                indicator: label.to_string(),
                detail: item.clone(),
            });
        }
    }
    Ok(())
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
    let (scan_dir, scan_mods, scan_procs, scan_svcs) = match policy {
        AntiCheatPolicy::Disabled => return Ok(()),
        AntiCheatPolicy::Strict => (true, true, true, true),
        AntiCheatPolicy::TargetOnly => (true, true, false, false),
    };

    if scan_svcs {
        check_names("running_service", running_services)?;
    }
    if scan_procs {
        check_names("running_process", running_procs)?;
    }
    if scan_mods {
        check_names("target_module", target_modules)?;
    }
    if scan_dir
        && let Some(dir) = target_dir.filter(|p| !p.as_os_str().is_empty())
        && let Some(found) = scan_dir_for_anticheat(dir, 3)
    {
        return Err(found);
    }
    Ok(())
}

/// Runs global + explicit-filename anti-cheat checks that do not require opening the target
/// process handle (`exe_path` filename -> running services -> running processes).
pub(crate) fn check_anticheat_pre_open(
    policy: &AntiCheatPolicy,
    exe_path: Option<&Path>,
) -> Result<(), AntiCheatFinding> {
    if matches!(policy, AntiCheatPolicy::Disabled) {
        return Ok(());
    }
    match_exe_filename(exe_path)?;
    if matches!(policy, AntiCheatPolicy::Strict) {
        let services = win32::enumerate_running_anticheat_services()
            .map_err(|e| AntiCheatFinding::probe_error("running_service", e))?;
        check_names("running_service", &services)?;

        let procs = win32::enumerate_running_process_names()
            .map_err(|e| AntiCheatFinding::probe_error("running_process", e))?;
        check_names("running_process", &procs)?;
    }
    Ok(())
}

/// Runs target-specific anti-cheat checks (`exe_path` filename -> target loaded modules ->
/// bounded target directory walk) in fastest-first order.
pub(crate) fn check_anticheat_target_only(
    policy: &AntiCheatPolicy,
    exe_path: Option<&Path>,
    pid: u32,
) -> Result<(), AntiCheatFinding> {
    if matches!(policy, AntiCheatPolicy::Disabled) {
        return Ok(());
    }
    match_exe_filename(exe_path)?;

    let modules = win32::enumerate_process_module_names(pid)
        .map_err(|e| AntiCheatFinding::probe_error("target_module", e))?;
    check_names("target_module", &modules)?;

    if let Some(dir) = exe_path
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
        && let Some(found) = scan_dir_for_anticheat(dir, 3)
    {
        return Err(found);
    }
    Ok(())
}

/// Runs the live OS anti-cheat guard for `exe_path` and `pid` under `policy`, short-circuiting
/// fastest-first (`exe_path` filename -> services -> processes -> modules -> bounded dir walk)
/// and failing closed on snapshot/SCM errors.
pub fn check_anticheat_guard(
    policy: &AntiCheatPolicy,
    exe_path: Option<&Path>,
    pid: u32,
) -> Result<(), AntiCheatFinding> {
    if matches!(policy, AntiCheatPolicy::Disabled) {
        return Ok(());
    }
    check_anticheat_pre_open(policy, exe_path)?;
    let resolved_exe = exe_path
        .map(PathBuf::from)
        .or_else(|| win32::query_process_image_path(pid));
    check_anticheat_target_only(policy, resolved_exe.as_deref(), pid)
}
