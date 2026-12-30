//! Optional audio tap shared-memory layout (`AudioTapSharedState`) and `KAUD` v1 UDP wire
//! constants.
//!
//! Separated from [`crate::SharedVirtInputState`] so generic virtual-input consumers have zero
//! coupling to WASAPI audio tapping or `KAUD` streaming.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Magic tag `"VAUD"` identifying a valid [`AudioTapSharedState`] shared-memory mapping.
pub const AUDIO_SHM_MAGIC: u32 = 0x5641_5544;
/// Current binary ABI version of [`AudioTapSharedState`].
pub const AUDIO_SHM_VERSION: u32 = 1;

/// `KAUD` v1 UDP packet magic header bytes (`"KAUD"`).
pub const KAUD_MAGIC: [u8; 4] = *b"KAUD";
/// `KAUD` wire protocol version (`1`).
pub const KAUD_VERSION: u8 = 1;
/// `KAUD` v1 fixed little-endian header length in bytes.
pub const KAUD_HEADER_LEN: usize = 16;
/// Default localhost UDP port for `KAUD` v1 audio tap packets.
pub const KAUD_DEFAULT_PORT: u16 = 3851;
/// `KAUD` flag bit 0: host PC local speakers are muted while streaming PCM.
pub const KAUD_FLAG_LOCAL_MUTED: u16 = 0x0001;
/// `KAUD` flag bit 1: PCM originated from an in-process WASAPI DLL audio tap.
pub const KAUD_FLAG_DLL_TAP: u16 = 0x0002;

/// Formats the Windows named shared-memory path for [`AudioTapSharedState`] using a custom prefix.
pub fn audio_shm_name_with_prefix(prefix: &str, pid: u32) -> String {
    format!("Local\\{prefix}Audio_{pid}")
}

/// Formats the default Windows named shared-memory path for [`AudioTapSharedState`].
pub fn audio_shm_name_for_pid(pid: u32) -> String {
    audio_shm_name_with_prefix(crate::DEFAULT_IPC_PREFIX, pid)
}

/// Fixed-width `#[repr(C)]` shared-memory layout for optional Pre-Mute WASAPI Audio Tap
/// configuration (host -> DLL) and live telemetry (DLL -> host).
///
/// Layout is identical on 64-bit (`x86_64`) and 32-bit (`x86`) Windows builds.
#[repr(C)]
pub struct AudioTapSharedState {
    pub magic: AtomicU32,
    pub version: AtomicU32,
    /// `1` = tap `IAudioRenderClient::ReleaseBuffer` and stream `KAUD` v1 UDP to localhost.
    pub enabled: AtomicU32,
    /// `1` = zero-fill & flag `AUDCLNT_BUFFERFLAGS_SILENT` after copying PCM.
    pub mute_local_speaker: AtomicU32,
    /// Destination localhost UDP port for `KAUD` v1 packets (e.g. `3851`).
    pub kaud_port: AtomicU32,
    /// `1` once `IAudioRenderClient::GetBuffer`/`ReleaseBuffer` hooks are installed and ready.
    pub active: AtomicU32,
    /// Detected native render sample rate (Hz).
    pub sample_rate: AtomicU32,
    /// Detected native render channel count.
    pub channels: AtomicU32,
    /// Monotonic count of `KAUD` v1 UDP packets sent by the DLL tap thread.
    pub packets_sent: AtomicU64,
    /// Monotonic count of raw PCM frames tapped from `ReleaseBuffer`.
    pub frames_captured: AtomicU64,
    /// Monotonic count of render buffers silenced (zeroed + SILENT flag).
    pub silenced_buffers: AtomicU64,
}

impl AudioTapSharedState {
    /// Initializes a freshly zeroed [`AudioTapSharedState`] shared-memory region.
    pub fn init_fresh(&self, enabled: bool, mute_local_speaker: bool, kaud_port: u16) {
        self.enabled.store(u32::from(enabled), Ordering::Release);
        self.mute_local_speaker
            .store(u32::from(enabled && mute_local_speaker), Ordering::Release);
        let port = if kaud_port > 0 {
            kaud_port
        } else {
            KAUD_DEFAULT_PORT
        };
        self.kaud_port.store(u32::from(port), Ordering::Release);
        self.active.store(0, Ordering::Release);
        self.sample_rate.store(0, Ordering::Release);
        self.channels.store(0, Ordering::Release);
        self.packets_sent.store(0, Ordering::Release);
        self.frames_captured.store(0, Ordering::Release);
        self.silenced_buffers.store(0, Ordering::Release);
        self.version.store(AUDIO_SHM_VERSION, Ordering::Release);
        self.magic.store(AUDIO_SHM_MAGIC, Ordering::Release);
    }

    /// Updates host-controlled audio tap settings on an already-initialized mapping without
    /// clobbering DLL-side active flags or telemetry.
    pub fn configure(&self, enabled: bool, mute_local_speaker: bool, kaud_port: u16) {
        let port = if kaud_port > 0 {
            kaud_port
        } else {
            KAUD_DEFAULT_PORT
        };
        self.kaud_port.store(u32::from(port), Ordering::Release);
        self.mute_local_speaker
            .store(u32::from(enabled && mute_local_speaker), Ordering::Release);
        self.enabled.store(u32::from(enabled), Ordering::Release);
    }

    /// Disables tapping and speaker muting cleanly (e.g. on detach).
    pub fn disable(&self) {
        self.enabled.store(0, Ordering::Release);
        self.mute_local_speaker.store(0, Ordering::Release);
    }

    /// Returns `true` iff magic and version match [`AUDIO_SHM_MAGIC`] / [`AUDIO_SHM_VERSION`].
    pub fn is_valid(&self) -> bool {
        self.magic.load(Ordering::Acquire) == AUDIO_SHM_MAGIC
            && self.version.load(Ordering::Acquire) == AUDIO_SHM_VERSION
    }
}
