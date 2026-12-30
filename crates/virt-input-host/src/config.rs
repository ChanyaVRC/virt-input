//! Configuration, timing profiles, coordinate spaces, and live status types for `virt-input-host`.

use crate::guard::AntiCheatPolicy;
use std::path::PathBuf;
use virt_input_protocol::audio::KAUD_DEFAULT_PORT;
use virt_input_protocol::{
    BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_X1, BTN_X2, DEFAULT_IPC_PREFIX, EVT_FLAG_COORD_CLIENT,
    EVT_FLAG_COORD_NORMALIZED_Q16, EVT_FLAG_COORD_SCREEN, SHM_FLAG_ROUTE_CHILD_WINDOWS,
    SHM_FLAG_SPOOF_WINDOW_VISIBILITY,
};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Primary 64-bit hook DLL filename produced by `crates/virt-input-hook`.
pub const DEFAULT_HOOK_DLL_NAME: &str = "virt_input_hook.dll";
/// Optional side-by-side 32-bit (x86 / WoW64) hook DLL filename.
pub const DEFAULT_HOOK_DLL_X86_NAME: &str = "virt_input_hook_x86.dll";

/// Detected CPU architecture of a target Windows process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum ProcessArch {
    X64,
    X86,
}

/// Mouse buttons supported by [`crate::VirtInputSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum MouseButton {
    #[default]
    Left,
    Right,
    Middle,
    X1,
    X2,
}

impl MouseButton {
    #[inline]
    pub const fn to_protocol_button(self) -> i32 {
        match self {
            Self::Left => BTN_LEFT,
            Self::Right => BTN_RIGHT,
            Self::Middle => BTN_MIDDLE,
            Self::X1 => BTN_X1,
            Self::X2 => BTN_X2,
        }
    }

    #[inline]
    pub const fn to_mk_mask(self) -> i32 {
        match self {
            Self::Left => 0x0001,
            Self::Right => 0x0002,
            Self::Middle => 0x0010,
            Self::X1 => 0x0020,
            Self::X2 => 0x0040,
        }
    }
}

/// Coordinate space used when encoding mouse positions sent to the hook DLL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum CoordSpace {
    /// Win32 screen coordinates (compatible with existing screen-space callers).
    #[default]
    Screen,
    /// Target-window client pixel coordinates (resolved inside target's DPI context).
    Client,
    /// Normalized `0.0..=1.0` client coordinates encoded as `0..=65535` (`Q16`) inside target DPI context.
    Normalized,
}

impl CoordSpace {
    #[inline]
    pub const fn to_event_flags(self) -> u32 {
        match self {
            Self::Screen => EVT_FLAG_COORD_SCREEN,
            Self::Client => EVT_FLAG_COORD_CLIENT,
            Self::Normalized => EVT_FLAG_COORD_NORMALIZED_Q16,
        }
    }
}

/// Explicit pacing parameters (in milliseconds) for multi-step virtual input sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct TimingParams {
    pub activate_settle_ms: u64,
    pub click_hover_ms: u64,
    pub click_hold_ms: u64,
    pub click_modifier_settle_ms: u64,
    pub click_modifier_release_delay_ms: u64,
    pub key_down_settle_ms: u64,
    pub drag_hover_ms: u64,
    pub drag_down_hold_ms: u64,
    pub drag_steps: usize,
    pub drag_step_delay_ms: u64,
    pub drag_end_settle_ms: u64,
}

/// Predefined or custom pacing profile for input sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum TimingProfile {
    /// Zero sleep between events (ideal for fast programmatic/test automation).
    Instant,
    /// Lightweight delays suitable for standard desktop/UI applications.
    DesktopUi,
    /// Frame-paced timings tuned for 30-60 FPS game loops (matches legacy proven defaults).
    #[default]
    GameFrameDefault,
    /// Caller-specified custom delays.
    Custom(TimingParams),
}

impl TimingProfile {
    pub const fn params(self) -> TimingParams {
        match self {
            Self::Instant => TimingParams {
                activate_settle_ms: 0,
                click_hover_ms: 0,
                click_hold_ms: 0,
                click_modifier_settle_ms: 0,
                click_modifier_release_delay_ms: 0,
                key_down_settle_ms: 0,
                drag_hover_ms: 0,
                drag_down_hold_ms: 0,
                drag_steps: 1,
                drag_step_delay_ms: 0,
                drag_end_settle_ms: 0,
            },
            Self::DesktopUi => TimingParams {
                activate_settle_ms: 25,
                click_hover_ms: 10,
                click_hold_ms: 20,
                click_modifier_settle_ms: 15,
                click_modifier_release_delay_ms: 15,
                key_down_settle_ms: 15,
                drag_hover_ms: 15,
                drag_down_hold_ms: 20,
                drag_steps: 6,
                drag_step_delay_ms: 8,
                drag_end_settle_ms: 20,
            },
            Self::GameFrameDefault => TimingParams {
                activate_settle_ms: 80,
                click_hover_ms: 40,
                click_hold_ms: 70,
                click_modifier_settle_ms: 55,
                click_modifier_release_delay_ms: 65,
                key_down_settle_ms: 65,
                drag_hover_ms: 45,
                drag_down_hold_ms: 60,
                drag_steps: 10,
                drag_step_delay_ms: 22,
                drag_end_settle_ms: 60,
            },
            Self::Custom(p) => p,
        }
    }
}

/// Optional configuration for the DLL's opt-in Pre-Mute WASAPI `KAUD` audio tap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct AudioTapConfig {
    pub enabled: bool,
    pub mute_local_speaker: bool,
    pub kaud_port: u16,
}

impl Default for AudioTapConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mute_local_speaker: false,
            kaud_port: KAUD_DEFAULT_PORT,
        }
    }
}

/// Parameters for attaching a [`crate::VirtInputSession`] to a target Windows process/window.
#[derive(Debug, Clone)]
pub struct AttachConfig {
    pub pid: u32,
    pub hwnd: isize,
    pub exe_path: Option<PathBuf>,
    pub dll_path: Option<PathBuf>,
    /// Optional explicit path to the 32-bit (`i686-pc-windows-msvc`) hook DLL for WoW64 targets.
    pub dll_path_x86: Option<PathBuf>,
    pub ipc_prefix: String,
    pub guard_policy: AntiCheatPolicy,
    pub timing: TimingProfile,
    pub coord_space: CoordSpace,
    pub attach_timeout_ms: u64,
    pub heartbeat_stale_ms: u64,
    /// When `true`, hooks `IsWindowVisible` -> `TRUE` and `IsIconic` -> `FALSE` for `hwnd` and
    /// its child windows while active (useful for off-screen or hidden target windows).
    pub spoof_window_visibility: bool,
    /// When `true`, resolves nested child HWNDs (`ChildWindowFromPointEx`) and routes mouse,
    /// keyboard, and character events to clicked child controls (e.g. Win32 Edit/Button, CEF).
    pub route_child_windows: bool,
    pub audio_tap: Option<AudioTapConfig>,
}

impl AttachConfig {
    /// Creates a safe default configuration (`AntiCheatPolicy::Strict`, `TimingProfile::GameFrameDefault`).
    pub fn new(pid: u32, hwnd: isize) -> Self {
        Self {
            pid,
            hwnd,
            exe_path: None,
            dll_path: None,
            dll_path_x86: None,
            ipc_prefix: DEFAULT_IPC_PREFIX.to_string(),
            guard_policy: AntiCheatPolicy::Strict,
            timing: TimingProfile::GameFrameDefault,
            coord_space: CoordSpace::Screen,
            attach_timeout_ms: 2_500,
            heartbeat_stale_ms: 5_000,
            spoof_window_visibility: false,
            route_child_windows: true,
            audio_tap: None,
        }
    }

    /// Encodes feature flags stored in [`virt_input_protocol::SharedVirtInputState::reserved_flags`].
    #[inline]
    pub fn shm_feature_flags(&self) -> u32 {
        let mut flags = 0u32;
        if self.spoof_window_visibility {
            flags |= SHM_FLAG_SPOOF_WINDOW_VISIBILITY;
        }
        if self.route_child_windows {
            flags |= SHM_FLAG_ROUTE_CHILD_WINDOWS;
        }
        flags
    }
}

/// Live telemetry snapshot for an attached [`crate::VirtInputSession`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct VirtInputStatus {
    pub attached: bool,
    pub active: bool,
    pub pid: Option<u32>,
    pub hwnd: Option<isize>,
    pub events_sent: u64,
    pub dll_events_processed: u64,
    pub hooks_installed_mask: u32,
    pub wndproc_subclassed: bool,
    pub dll_arch_bits: u32,
    pub host_generation: u64,
    pub dll_generation: u64,
    pub heartbeat_age_ms: Option<u64>,
    pub dll_path: Option<String>,
    pub audio_tap_active: bool,
    pub audio_tap_packets_sent: u64,
    pub audio_tap_frames_captured: u64,
    pub audio_tap_silenced_buffers: u64,
    pub audio_tap_sample_rate: u32,
    pub audio_tap_channels: u32,
    pub host_speaker_silenced_by_audio_tap: bool,
}
