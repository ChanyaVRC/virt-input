//! Structured error types for `virt-input-host`.

use crate::guard::AntiCheatFinding;
use std::fmt;

/// Error returned by [`crate::VirtInputSession`] attachment and input dispatch operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VirtInputError {
    InvalidTarget { pid: u32, hwnd: isize },
    AntiCheatBlocked(AntiCheatFinding),
    DllNotFound { searched: Vec<String> },
    ShmCreationFailed(String),
    InjectFailed { pid: u32, reason: String },
    AttachTimeout { pid: u32, timeout_ms: u64 },
    AlreadyDetached,
    Inactive,
    ShmInvalid,
    RingFull,
    InvalidGamepadSlot { user_index: u32 },
    UnsupportedArchitecture { pid: u32, detail: String },
    UnsupportedPlatform,
}

impl fmt::Display for VirtInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget { pid, hwnd } => {
                write!(f, "invalid target pid ({pid}) or hwnd (0x{hwnd:X})")
            }
            Self::AntiCheatBlocked(finding) => write!(
                f,
                "anti-cheat guard blocked attachment ({}): {} ({})",
                finding.indicator, finding.source, finding.detail
            ),
            Self::DllNotFound { searched } => {
                write!(f, "hook DLL not found (searched: {})", searched.join(", "))
            }
            Self::ShmCreationFailed(msg) => write!(f, "shared-memory setup failed: {msg}"),
            Self::InjectFailed { pid, reason } => {
                write!(f, "DLL injection failed for PID {pid}: {reason}")
            }
            Self::AttachTimeout { pid, timeout_ms } => write!(
                f,
                "DLL heartbeat/generation handshake timed out after {timeout_ms}ms for PID {pid}"
            ),
            Self::AlreadyDetached => write!(f, "virtual input session is already detached"),
            Self::Inactive => write!(f, "virtual input session is inactive"),
            Self::ShmInvalid => write!(f, "shared-memory header is invalid"),
            Self::RingFull => write!(f, "virtual input event ring buffer is full"),
            Self::InvalidGamepadSlot { user_index } => write!(
                f,
                "invalid XInput controller user_index ({user_index}); valid range is 0..4"
            ),
            Self::UnsupportedArchitecture { pid, detail } => {
                write!(
                    f,
                    "unsupported target process architecture for PID {pid}: {detail}"
                )
            }
            Self::UnsupportedPlatform => {
                write!(f, "isolated virtual input is only supported on Windows")
            }
        }
    }
}

impl std::error::Error for VirtInputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AntiCheatBlocked(finding) => Some(finding),
            _ => None,
        }
    }
}

impl From<AntiCheatFinding> for VirtInputError {
    fn from(finding: AntiCheatFinding) -> Self {
        Self::AntiCheatBlocked(finding)
    }
}
