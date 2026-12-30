//! Structured error types for `virt-input-host`.

use crate::guard::AntiCheatFinding;
use thiserror::Error;

/// Error returned by [`crate::VirtInputSession`] attachment and input dispatch operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VirtInputError {
    #[error("invalid target pid ({pid}) or hwnd (0x{hwnd:X})")]
    InvalidTarget { pid: u32, hwnd: isize },

    #[error("anti-cheat guard blocked attachment ({}): {} ({})", .0.indicator, .0.source, .0.detail)]
    AntiCheatBlocked(#[from] AntiCheatFinding),

    #[error("hook DLL not found (searched: {})", .searched.join(", "))]
    DllNotFound { searched: Vec<String> },

    #[error("shared-memory setup failed: {0}")]
    ShmCreationFailed(String),

    #[error("DLL injection failed for PID {pid}: {reason}")]
    InjectFailed { pid: u32, reason: String },

    #[error("DLL heartbeat/generation handshake timed out after {timeout_ms}ms for PID {pid}")]
    AttachTimeout { pid: u32, timeout_ms: u64 },

    #[error("virtual input session is already detached")]
    AlreadyDetached,

    #[error("virtual input session is inactive")]
    Inactive,

    #[error("shared-memory header is invalid")]
    ShmInvalid,

    #[error("virtual input event ring buffer is full")]
    RingFull,

    #[error("invalid XInput controller user_index ({user_index}); valid range is 0..4")]
    InvalidGamepadSlot { user_index: u32 },

    #[error("unsupported target process architecture for PID {pid}: {detail}")]
    UnsupportedArchitecture { pid: u32, detail: String },

    #[error("isolated virtual input is only supported on Windows")]
    UnsupportedPlatform,
}
