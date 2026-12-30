//! Lock-free, fixed-width (`#[repr(C)]`) shared-memory IPC protocol v3 for isolated virtual input.
//!
//! Designed with zero external dependencies and identical memory layout across 64-bit (`x86_64`)
//! and 32-bit (`x86` / WoW64) Windows binaries so a 64-bit host can safely drive both 64-bit and
//! 32-bit target processes.

pub mod audio;
pub mod gamepad;

pub use gamepad::{
    GAMEPAD_BTN_A, GAMEPAD_BTN_B, GAMEPAD_BTN_BACK, GAMEPAD_BTN_DPAD_DOWN, GAMEPAD_BTN_DPAD_LEFT,
    GAMEPAD_BTN_DPAD_RIGHT, GAMEPAD_BTN_DPAD_UP, GAMEPAD_BTN_GUIDE, GAMEPAD_BTN_LEFT_SHOULDER,
    GAMEPAD_BTN_LEFT_THUMB, GAMEPAD_BTN_RIGHT_SHOULDER, GAMEPAD_BTN_RIGHT_THUMB, GAMEPAD_BTN_START,
    GAMEPAD_BTN_X, GAMEPAD_BTN_Y, GamepadState, GamepadVibration, XUSER_MAX_COUNT,
};

use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};

/// Magic tag `"VIP3"` identifying a valid v3 [`SharedVirtInputState`] mapping.
pub const SHM_MAGIC: u32 = 0x5649_5033;
/// Current binary ABI version of [`SharedVirtInputState`].
pub const SHM_VERSION: u32 = 3;
/// Power-of-two capacity of the SPSC event ring buffer.
pub const EVENT_RING_CAP: usize = 128;
/// Default Windows `Local\` kernel object prefix for virtual-input shared memory & events.
pub const DEFAULT_IPC_PREFIX: &str = "VirtInput";

// =============================================================================
// Event Kinds
// =============================================================================

pub const EVT_NONE: u32 = 0;
/// Mouse move. `arg0 = x`, `arg1 = y`, `arg2 = mk_buttons_mask`, `flags` carries [`CoordSpace`].
pub const EVT_MOUSE_MOVE: u32 = 1;
/// Mouse button down. `arg0 = x`, `arg1 = y`, `arg2 = BTN_*`, `flags` carries [`CoordSpace`].
pub const EVT_MOUSE_DOWN: u32 = 2;
/// Mouse button up. `arg0 = x`, `arg1 = y`, `arg2 = BTN_*`, `flags` carries [`CoordSpace`].
pub const EVT_MOUSE_UP: u32 = 3;
/// Vertical mouse wheel. `arg0 = x`, `arg1 = y`, `arg2 = wheel_delta`, `flags` carries [`CoordSpace`].
pub const EVT_MOUSE_WHEEL: u32 = 4;
/// Key down. `arg0 = vk`, `arg1 = scan_code`, `arg2 = extended (0/1)`.
pub const EVT_KEY_DOWN: u32 = 5;
/// Key up. `arg0 = vk`, `arg1 = scan_code`, `arg2 = extended (0/1)`.
pub const EVT_KEY_UP: u32 = 6;
/// Relative raw mouse delta. `arg0 = dx`, `arg1 = dy`, `arg2 = 0`.
pub const EVT_RAW_MOUSE_DELTA: u32 = 7;
/// Releases all virtual keys, mouse buttons, and virtual capture state.
pub const EVT_RELEASE_ALL: u32 = 8;
/// Sends synthetic `WM_ACTIVATEAPP` / `WM_NCACTIVATE` / `WM_ACTIVATE` / `WM_SETFOCUS`.
pub const EVT_ACTIVATE_WINDOW: u32 = 9;
/// Reserved for Phase 2: Unicode character input (`WM_CHAR` / `WM_UNICHAR`).
/// `arg0 = unicode_scalar_or_utf16`, `arg1 = repeat_count`.
pub const EVT_CHAR: u32 = 10;
/// Reserved for Phase 2: Horizontal mouse wheel (`WM_MOUSEHWHEEL`).
/// `arg0 = x`, `arg1 = y`, `arg2 = wheel_delta`, `flags` carries [`CoordSpace`].
pub const EVT_MOUSE_HWHEEL: u32 = 11;
/// Reserved for Phase 2: Mouse double-click (`WM_*BUTTONDBLCLK`).
/// `arg0 = x`, `arg1 = y`, `arg2 = BTN_*`, `flags` carries [`CoordSpace`].
pub const EVT_MOUSE_DBLCLK: u32 = 12;
/// Retargets active input to a new `HWND` within the same process.
/// `arg0 = hwnd_low_32`, `arg1 = hwnd_high_32`.
pub const EVT_RETARGET_HWND: u32 = 13;

// =============================================================================
// Mouse Buttons & Coordinate Space Flags
// =============================================================================

pub const BTN_LEFT: i32 = 0;
pub const BTN_RIGHT: i32 = 1;
pub const BTN_MIDDLE: i32 = 2;
pub const BTN_X1: i32 = 3;
pub const BTN_X2: i32 = 4;

/// Bitmask for coordinate space encoded in [`VirtInputEvent::flags`] bits `0..2`.
pub const EVT_FLAG_COORD_SPACE_MASK: u32 = 0x0003;
/// Coordinates in `arg0`/`arg1` are Win32 screen coordinates.
pub const EVT_FLAG_COORD_SCREEN: u32 = 0x0000;
/// Coordinates in `arg0`/`arg1` are target-window client pixel coordinates.
pub const EVT_FLAG_COORD_CLIENT: u32 = 0x0001;
/// Coordinates in `arg0`/`arg1` are normalized `0..=65535` (`Q16`) client-area coordinates.
pub const EVT_FLAG_COORD_NORMALIZED_Q16: u32 = 0x0002;
/// Optional event flag: use `WM_SYSKEYDOWN`/`WM_SYSKEYUP` for Alt-modified key events.
pub const EVT_FLAG_SYSKEY: u32 = 0x0004;
/// Optional event flag on [`EVT_CHAR`]: dispatch `WM_UNICHAR` instead of UTF-16 `WM_CHAR`.
pub const EVT_FLAG_UNICHAR: u32 = 0x0008;
/// Optional event flag on [`EVT_MOUSE_WHEEL`]/[`EVT_MOUSE_HWHEEL`]: use the DLL's live
/// `cursor_screen_x`/`cursor_screen_y` instead of overwriting it with `arg0`/`arg1`.
pub const EVT_FLAG_USE_LIVE_CURSOR: u32 = 0x0010;

// =============================================================================
// Shared State Feature Flags (`SharedVirtInputState::reserved_flags`)
// =============================================================================

/// When set in [`SharedVirtInputState::reserved_flags`], hooks `IsWindowVisible` -> `TRUE` and
/// `IsIconic` -> `FALSE` for `target_hwnd` and its child windows while active.
pub const SHM_FLAG_SPOOF_WINDOW_VISIBILITY: u32 = 1 << 0;
/// When set in [`SharedVirtInputState::reserved_flags`], resolves child HWNDs under virtual
/// mouse coordinates (`ChildWindowFromPointEx`) and routes mouse/key/char events to clicked child
/// controls (e.g. Win32 Edit/Button, Electron/CEF `Chrome_RenderWidgetHostHWND`).
pub const SHM_FLAG_ROUTE_CHILD_WINDOWS: u32 = 1 << 1;

/// Maximum value for Q16 normalized coordinate encoding (`0..=65535` maps to `0.0..=1.0`).
pub const NORMALIZED_Q16_MAX: i32 = 65_535;

/// Encodes a normalized `0.0..=1.0` coordinate into `0..=65535` (`Q16`).
#[inline]
pub fn encode_normalized_q16(v: f32) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    (v.clamp(0.0, 1.0) * (NORMALIZED_Q16_MAX as f32)).round() as i32
}

/// Decodes a `0..=65535` (`Q16`) coordinate into a pixel offset inside `[0, span)` (or `0` when
/// `span_px <= 1`).
#[inline]
pub fn decode_normalized_q16(q16: i32, span_px: i32) -> i32 {
    if span_px <= 1 {
        return 0;
    }
    let clamped = q16.clamp(0, NORMALIZED_Q16_MAX) as i64;
    let max_px = (span_px - 1) as i64;
    ((clamped * max_px + (NORMALIZED_Q16_MAX as i64) / 2) / (NORMALIZED_Q16_MAX as i64)) as i32
}

// =============================================================================
// Installed Hook Bitmask
// =============================================================================

pub const HOOK_MASK_GET_FOREGROUND: u32 = 1 << 0;
pub const HOOK_MASK_GET_ACTIVE: u32 = 1 << 1;
pub const HOOK_MASK_GET_FOCUS: u32 = 1 << 2;
pub const HOOK_MASK_GET_CURSOR_POS: u32 = 1 << 3;
pub const HOOK_MASK_GET_PHYS_CURSOR_POS: u32 = 1 << 4;
pub const HOOK_MASK_SET_CURSOR_POS: u32 = 1 << 5;
pub const HOOK_MASK_CLIP_CURSOR: u32 = 1 << 6;
pub const HOOK_MASK_GET_CLIP_CURSOR: u32 = 1 << 7;
pub const HOOK_MASK_GET_ASYNC_KEY_STATE: u32 = 1 << 8;
pub const HOOK_MASK_GET_KEY_STATE: u32 = 1 << 9;
pub const HOOK_MASK_GET_KEYBOARD_STATE: u32 = 1 << 10;
pub const HOOK_MASK_GET_RAW_INPUT_DATA: u32 = 1 << 11;
pub const HOOK_MASK_WINDOW_FROM_POINT: u32 = 1 << 12;
pub const HOOK_MASK_TRACK_MOUSE_EVENT: u32 = 1 << 13;
pub const HOOK_MASK_SET_CAPTURE: u32 = 1 << 14;
pub const HOOK_MASK_GET_CAPTURE: u32 = 1 << 15;
pub const HOOK_MASK_RELEASE_CAPTURE: u32 = 1 << 16;
pub const HOOK_MASK_WASAPI_AUDIO_TAP: u32 = 1 << 17;
// Reserved bits for Phase 2 hooks
pub const HOOK_MASK_GET_MESSAGE_POS: u32 = 1 << 18;
pub const HOOK_MASK_GET_RAW_INPUT_BUFFER: u32 = 1 << 19;
pub const HOOK_MASK_IS_WINDOW_VISIBLE: u32 = 1 << 20;
pub const HOOK_MASK_IS_ICONIC: u32 = 1 << 21;
pub const HOOK_MASK_XINPUT: u32 = 1 << 22;
pub const HOOK_MASK_DINPUT: u32 = 1 << 23;

// =============================================================================
// Kernel Object Naming
// =============================================================================

/// Formats the Windows named shared-memory path for a given prefix and target PID.
pub fn shm_name_with_prefix(prefix: &str, pid: u32) -> String {
    format!("Local\\{prefix}_{pid}")
}

/// Formats the Windows named wake-event path for a given prefix and target PID.
pub fn event_name_with_prefix(prefix: &str, pid: u32) -> String {
    format!("Local\\{prefix}Evt_{pid}")
}

// =============================================================================
// Fixed-Width Event Slot & Shared State (v3)
// =============================================================================

/// Fixed-width 32-byte ring-buffer slot shared between host producer and DLL consumer.
#[repr(C)]
pub struct VirtInputEventSlot {
    /// `0` = empty, non-zero = ready event sequence number.
    pub seq: AtomicU32,
    pub kind: AtomicU32,
    pub flags: AtomicU32,
    pub arg0: AtomicI32,
    pub arg1: AtomicI32,
    pub arg2: AtomicI32,
    pub arg3: AtomicI32,
    pub reserved: AtomicU32,
}

/// Plain-value copy of an event enqueued into or popped from [`SharedVirtInputState::ring`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtInputEvent {
    pub kind: u32,
    pub flags: u32,
    pub arg0: i32,
    pub arg1: i32,
    pub arg2: i32,
    pub arg3: i32,
}

impl VirtInputEvent {
    /// Convenience constructor with `flags = 0` and `arg3 = 0`.
    #[inline]
    pub const fn new(kind: u32, arg0: i32, arg1: i32, arg2: i32) -> Self {
        Self {
            kind,
            flags: 0,
            arg0,
            arg1,
            arg2,
            arg3: 0,
        }
    }

    /// Convenience constructor with explicit `flags` and `arg3 = 0`.
    #[inline]
    pub const fn with_flags(kind: u32, flags: u32, arg0: i32, arg1: i32, arg2: i32) -> Self {
        Self {
            kind,
            flags,
            arg0,
            arg1,
            arg2,
            arg3: 0,
        }
    }
}

/// Lock-free, fixed-width `#[repr(C)]` shared-memory block between host and hook DLL (v3).
///
/// Every field uses explicit-width atomics (`AtomicU32` / `AtomicU64` / `AtomicI32` / `AtomicU8`)
/// at naturally 8-byte aligned offsets with zero implicit padding, guaranteeing identical binary
/// layout between 64-bit (`x86_64`) and 32-bit (`x86` / WoW64) builds.
#[repr(C)]
pub struct SharedVirtInputState {
    // --- Header & lifecycle handshake (offsets 0..32) ---
    pub magic: AtomicU32,
    pub version: AtomicU32,
    /// `1` = isolated virtual input active; `0` = instant passthrough & zero interference.
    pub active: AtomicU32,
    /// `1` = host requested clean detach (DLL releases virtual state and idles in passthrough).
    pub detach_requested: AtomicU32,
    /// Monotonic generation bumped by the host on every attach / re-attach.
    pub host_generation: AtomicU64,
    /// Echoed by the DLL once it has synced WndProc subclassing & heartbeat for `host_generation`.
    pub dll_generation: AtomicU64,

    // --- Target window, virtual cursor & clip rect (offsets 32..72) ---
    /// Target window `HWND` stored as fixed-width `u64` (sign/zero extended from `isize`).
    pub target_hwnd: AtomicU64,
    /// Virtual cursor X in Win32 screen coordinates.
    pub cursor_screen_x: AtomicI32,
    /// Virtual cursor Y in Win32 screen coordinates.
    pub cursor_screen_y: AtomicI32,
    /// `1` when the target app has set a virtual clip rect via `ClipCursor`.
    pub clip_rect_active: AtomicU32,
    /// Reserved flags for future protocol extensions.
    pub reserved_flags: AtomicU32,
    pub clip_rect_left: AtomicI32,
    pub clip_rect_top: AtomicI32,
    pub clip_rect_right: AtomicI32,
    pub clip_rect_bottom: AtomicI32,

    // --- DLL telemetry (offsets 72..104) ---
    /// Set to `1` by DLL once initialized.
    pub dll_attached: AtomicU32,
    /// Bitmask of successfully installed hooks (`HOOK_MASK_*`).
    pub hooks_installed_mask: AtomicU32,
    /// Set to `1` once target HWND `WndProc` is subclassed.
    pub wndproc_subclassed: AtomicU32,
    /// Pointer width of the attached DLL (`64` or `32`).
    pub dll_arch_bits: AtomicU32,
    /// Millisecond timestamp (`GetTickCount64`) updated continuously by DLL watcher.
    pub hook_heartbeat_ms: AtomicU64,
    /// Total virtual input events processed by DLL.
    pub injected_events_count: AtomicU64,

    // --- Ring buffer cursors (offsets 104..128) ---
    /// Monotonic ring buffer write cursor (host producer).
    pub ring_write_idx: AtomicU64,
    /// Monotonic ring buffer read cursor (DLL consumer).
    pub ring_read_idx: AtomicU64,
    /// Monotonic event sequence number.
    pub event_seq: AtomicU64,

    // --- Virtual keyboard state (offsets 128..640) ---
    /// Virtual key & mouse button states (`0x80` = pressed, `0x01` = toggled).
    pub key_states: [AtomicU8; 256],
    /// Reserved for Phase 2 `GetAsyncKeyState` LSB edge-trigger latching (`1` = pressed since poll).
    pub key_latched: [AtomicU8; 256],

    // --- Fixed-width extension block (offsets 640..768) ---
    /// Reserved 128-byte extension area (e.g. Phase 2 XInput state) without bumping ABI version.
    pub ext_reserved: [AtomicU64; 16],

    // --- Lock-free SPSC event ring buffer (offsets 768..4864) ---
    pub ring: [VirtInputEventSlot; EVENT_RING_CAP],
}

impl SharedVirtInputState {
    /// Initializes a freshly created (zeroed) shared-memory region for `target_hwnd`.
    ///
    /// Sets `host_generation = 1` and writes `SHM_MAGIC` last with `Release` ordering so a
    /// concurrent reader sees a fully initialized header once `is_valid()` returns `true`.
    pub fn init_fresh(&self, target_hwnd: u64, initial_x: i32, initial_y: i32) {
        self.active.store(0, Ordering::Release);
        self.detach_requested.store(0, Ordering::Release);
        self.host_generation.store(1, Ordering::Release);
        self.dll_generation.store(0, Ordering::Release);
        self.target_hwnd.store(target_hwnd, Ordering::Release);
        self.cursor_screen_x.store(initial_x, Ordering::Release);
        self.cursor_screen_y.store(initial_y, Ordering::Release);
        self.clip_rect_active.store(0, Ordering::Release);
        self.reserved_flags.store(0, Ordering::Release);
        self.clip_rect_left.store(0, Ordering::Release);
        self.clip_rect_top.store(0, Ordering::Release);
        self.clip_rect_right.store(0, Ordering::Release);
        self.clip_rect_bottom.store(0, Ordering::Release);
        self.dll_attached.store(0, Ordering::Release);
        self.hooks_installed_mask.store(0, Ordering::Release);
        self.wndproc_subclassed.store(0, Ordering::Release);
        self.dll_arch_bits.store(0, Ordering::Release);
        self.hook_heartbeat_ms.store(0, Ordering::Release);
        self.injected_events_count.store(0, Ordering::Release);
        self.ring_write_idx.store(0, Ordering::Release);
        self.ring_read_idx.store(0, Ordering::Release);
        self.event_seq.store(0, Ordering::Release);
        self.clear_all_keys();
        for ext in &self.ext_reserved {
            ext.store(0, Ordering::Relaxed);
        }
        for slot in &self.ring {
            slot.seq.store(0, Ordering::Release);
            slot.kind.store(EVT_NONE, Ordering::Relaxed);
            slot.flags.store(0, Ordering::Relaxed);
            slot.arg0.store(0, Ordering::Relaxed);
            slot.arg1.store(0, Ordering::Relaxed);
            slot.arg2.store(0, Ordering::Relaxed);
            slot.arg3.store(0, Ordering::Relaxed);
            slot.reserved.store(0, Ordering::Relaxed);
        }
        self.version.store(SHM_VERSION, Ordering::Release);
        self.magic.store(SHM_MAGIC, Ordering::Release);
    }

    /// Re-attaches cleanly to an already-valid shared-memory mapping owned by a live DLL in the
    /// same target PID without clobbering DLL-side attachment/hook telemetry or ring cursors.
    ///
    /// Returns the newly bumped `host_generation` that the DLL must acknowledge via
    /// `dll_generation`.
    pub fn prepare_reattach(&self, target_hwnd: u64, initial_x: i32, initial_y: i32) -> u64 {
        self.detach_requested.store(0, Ordering::Release);
        self.clear_all_keys();
        self.clip_rect_active.store(0, Ordering::Release);
        self.target_hwnd.store(target_hwnd, Ordering::Release);
        self.cursor_screen_x.store(initial_x, Ordering::Release);
        self.cursor_screen_y.store(initial_y, Ordering::Release);
        self.active.store(1, Ordering::Release);
        self.host_generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    /// Returns `true` iff `magic == SHM_MAGIC` and `version == SHM_VERSION`.
    pub fn is_valid(&self) -> bool {
        self.magic.load(Ordering::Acquire) == SHM_MAGIC
            && self.version.load(Ordering::Acquire) == SHM_VERSION
    }

    /// Clears all virtual key states and edge-latch bits.
    pub fn clear_all_keys(&self) {
        for slot in &self.key_states {
            slot.store(0, Ordering::Relaxed);
        }
        for latch in &self.key_latched {
            latch.store(0, Ordering::Relaxed);
        }
    }

    /// Updates a single virtual key state (`0x80` = pressed, `0x01` = toggled).
    pub fn set_key_down(&self, vk: usize, down: bool) {
        if vk >= 256 {
            return;
        }
        if down {
            let prev = self.key_states[vk].load(Ordering::Relaxed);
            let toggled = (prev & 0x01) ^ 0x01;
            self.key_states[vk].store(0x80 | toggled, Ordering::Release);
            self.key_latched[vk].store(1, Ordering::Release);
        } else {
            let prev = self.key_states[vk].load(Ordering::Relaxed);
            self.key_states[vk].store(prev & 0x01, Ordering::Release);
        }
    }

    /// Consumes the edge-trigger latch bit for `vk` (Win32 `GetAsyncKeyState` LSB `0x0001`
    /// semantics: returns `true` at most once per key press).
    ///
    /// Acts as the single modifier-aliasing layer: writers record only the exact pressed VK
    /// (never mirroring L/R back onto generic `VK_SHIFT`/`VK_CONTROL`/`VK_MENU`), while readers
    /// alias generic <-> L/R here so pressing `VK_LSHIFT` never lights up or latches `VK_RSHIFT`.
    pub fn consume_key_latched(&self, vk: i32) -> bool {
        if !(0..256).contains(&vk) {
            return false;
        }
        let u = vk as usize;
        let direct = self.key_latched[u].swap(0, Ordering::AcqRel) != 0;
        let mapped = match u {
            0xA0 | 0xA1 => self.key_latched[0x10].swap(0, Ordering::AcqRel) != 0,
            0xA2 | 0xA3 => self.key_latched[0x11].swap(0, Ordering::AcqRel) != 0,
            0xA4 | 0xA5 => self.key_latched[0x12].swap(0, Ordering::AcqRel) != 0,
            0x10 => {
                let l = self.key_latched[0xA0].swap(0, Ordering::AcqRel) != 0;
                let r = self.key_latched[0xA1].swap(0, Ordering::AcqRel) != 0;
                l || r
            }
            0x11 => {
                let l = self.key_latched[0xA2].swap(0, Ordering::AcqRel) != 0;
                let r = self.key_latched[0xA3].swap(0, Ordering::AcqRel) != 0;
                l || r
            }
            0x12 => {
                let l = self.key_latched[0xA4].swap(0, Ordering::AcqRel) != 0;
                let r = self.key_latched[0xA5].swap(0, Ordering::AcqRel) != 0;
                l || r
            }
            _ => false,
        };
        direct || mapped
    }

    /// Reads virtual key state (`0x80` bit = down, `0x01` bit = toggled), mapping left/right
    /// modifier VKs (`VK_LSHIFT`/`VK_RSHIFT`, etc.) onto generic modifiers as well.
    pub fn read_key_state(&self, vk: i32) -> u8 {
        if !(0..256).contains(&vk) {
            return 0;
        }
        let u = vk as usize;
        let direct = self.key_states[u].load(Ordering::Acquire);
        let mapped = match u {
            0xA0 | 0xA1 => self.key_states[0x10].load(Ordering::Acquire), // L/R SHIFT -> VK_SHIFT
            0xA2 | 0xA3 => self.key_states[0x11].load(Ordering::Acquire), // L/R CTRL -> VK_CONTROL
            0xA4 | 0xA5 => self.key_states[0x12].load(Ordering::Acquire), // L/R ALT -> VK_MENU
            0x10 => {
                self.key_states[0xA0].load(Ordering::Acquire)
                    | self.key_states[0xA1].load(Ordering::Acquire)
            }
            0x11 => {
                self.key_states[0xA2].load(Ordering::Acquire)
                    | self.key_states[0xA3].load(Ordering::Acquire)
            }
            0x12 => {
                self.key_states[0xA4].load(Ordering::Acquire)
                    | self.key_states[0xA5].load(Ordering::Acquire)
            }
            _ => 0,
        };
        direct | mapped
    }

    /// Enqueues an event into the lock-free SPSC ring buffer (host producer).
    /// Returns `true` if written, `false` if the ring is full.
    pub fn push_event(&self, evt: VirtInputEvent) -> bool {
        let w = self.ring_write_idx.load(Ordering::Relaxed);
        let r = self.ring_read_idx.load(Ordering::Acquire);
        if w.wrapping_sub(r) >= EVENT_RING_CAP as u64 {
            return false;
        }
        let idx = (w as usize) & (EVENT_RING_CAP - 1);
        let slot = &self.ring[idx];
        slot.kind.store(evt.kind, Ordering::Relaxed);
        slot.flags.store(evt.flags, Ordering::Relaxed);
        slot.arg0.store(evt.arg0, Ordering::Relaxed);
        slot.arg1.store(evt.arg1, Ordering::Relaxed);
        slot.arg2.store(evt.arg2, Ordering::Relaxed);
        slot.arg3.store(evt.arg3, Ordering::Relaxed);
        let seq = (self
            .event_seq
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1) as u32)
            .max(1);
        slot.seq.store(seq, Ordering::Release);
        self.ring_write_idx
            .store(w.wrapping_add(1), Ordering::Release);
        true
    }

    /// Pops the next ready event from the ring buffer (DLL consumer).
    pub fn pop_event(&self) -> Option<VirtInputEvent> {
        let r = self.ring_read_idx.load(Ordering::Relaxed);
        let w = self.ring_write_idx.load(Ordering::Acquire);
        if r == w {
            return None;
        }
        let idx = (r as usize) & (EVENT_RING_CAP - 1);
        let slot = &self.ring[idx];
        if slot.seq.load(Ordering::Acquire) == 0 {
            return None;
        }
        let evt = VirtInputEvent {
            kind: slot.kind.load(Ordering::Relaxed),
            flags: slot.flags.load(Ordering::Relaxed),
            arg0: slot.arg0.load(Ordering::Relaxed),
            arg1: slot.arg1.load(Ordering::Relaxed),
            arg2: slot.arg2.load(Ordering::Relaxed),
            arg3: slot.arg3.load(Ordering::Relaxed),
        };
        slot.seq.store(0, Ordering::Release);
        self.ring_read_idx
            .store(r.wrapping_add(1), Ordering::Release);
        Some(evt)
    }

    /// Returns `true` when at least one unconsumed event is pending in the ring buffer.
    pub fn has_pending_events(&self) -> bool {
        let r = self.ring_read_idx.load(Ordering::Acquire);
        let w = self.ring_write_idx.load(Ordering::Acquire);
        r != w
    }
}

/// Converts a Windows `HWND` (`isize`) into the protocol's fixed-width `u64` representation.
#[inline]
pub const fn hwnd_to_u64(hwnd: isize) -> u64 {
    hwnd as usize as u64
}

/// Converts a protocol fixed-width `u64` handle back into a native `isize` `HWND`.
#[inline]
pub const fn u64_to_hwnd(raw: u64) -> isize {
    raw as usize as isize
}

#[cfg(test)]
mod tests {
    use super::audio::*;
    use super::*;
    use core::mem::{MaybeUninit, align_of, offset_of, size_of};

    #[test]
    fn shared_state_abi_sizes_alignments_and_offsets_are_fixed_width() {
        assert_eq!(size_of::<VirtInputEventSlot>(), 32);
        assert_eq!(align_of::<VirtInputEventSlot>(), 4);
        assert_eq!(offset_of!(VirtInputEventSlot, seq), 0);
        assert_eq!(offset_of!(VirtInputEventSlot, kind), 4);
        assert_eq!(offset_of!(VirtInputEventSlot, flags), 8);
        assert_eq!(offset_of!(VirtInputEventSlot, arg0), 12);
        assert_eq!(offset_of!(VirtInputEventSlot, arg1), 16);
        assert_eq!(offset_of!(VirtInputEventSlot, arg2), 20);
        assert_eq!(offset_of!(VirtInputEventSlot, arg3), 24);
        assert_eq!(offset_of!(VirtInputEventSlot, reserved), 28);

        assert_eq!(align_of::<SharedVirtInputState>(), 8);
        assert_eq!(offset_of!(SharedVirtInputState, magic), 0);
        assert_eq!(offset_of!(SharedVirtInputState, version), 4);
        assert_eq!(offset_of!(SharedVirtInputState, active), 8);
        assert_eq!(offset_of!(SharedVirtInputState, detach_requested), 12);
        assert_eq!(offset_of!(SharedVirtInputState, host_generation), 16);
        assert_eq!(offset_of!(SharedVirtInputState, dll_generation), 24);
        assert_eq!(offset_of!(SharedVirtInputState, target_hwnd), 32);
        assert_eq!(offset_of!(SharedVirtInputState, cursor_screen_x), 40);
        assert_eq!(offset_of!(SharedVirtInputState, cursor_screen_y), 44);
        assert_eq!(offset_of!(SharedVirtInputState, clip_rect_active), 48);
        assert_eq!(offset_of!(SharedVirtInputState, reserved_flags), 52);
        assert_eq!(offset_of!(SharedVirtInputState, clip_rect_left), 56);
        assert_eq!(offset_of!(SharedVirtInputState, dll_attached), 72);
        assert_eq!(offset_of!(SharedVirtInputState, hooks_installed_mask), 76);
        assert_eq!(offset_of!(SharedVirtInputState, wndproc_subclassed), 80);
        assert_eq!(offset_of!(SharedVirtInputState, dll_arch_bits), 84);
        assert_eq!(offset_of!(SharedVirtInputState, hook_heartbeat_ms), 88);
        assert_eq!(offset_of!(SharedVirtInputState, injected_events_count), 96);
        assert_eq!(offset_of!(SharedVirtInputState, ring_write_idx), 104);
        assert_eq!(offset_of!(SharedVirtInputState, ring_read_idx), 112);
        assert_eq!(offset_of!(SharedVirtInputState, event_seq), 120);
        assert_eq!(offset_of!(SharedVirtInputState, key_states), 128);
        assert_eq!(offset_of!(SharedVirtInputState, key_latched), 384);
        assert_eq!(offset_of!(SharedVirtInputState, ext_reserved), 640);
        assert_eq!(offset_of!(SharedVirtInputState, ring), 768);
        assert_eq!(size_of::<SharedVirtInputState>(), 768 + EVENT_RING_CAP * 32);

        assert_eq!(align_of::<AudioTapSharedState>(), 8);
        assert_eq!(offset_of!(AudioTapSharedState, magic), 0);
        assert_eq!(offset_of!(AudioTapSharedState, version), 4);
        assert_eq!(offset_of!(AudioTapSharedState, enabled), 8);
        assert_eq!(offset_of!(AudioTapSharedState, mute_local_speaker), 12);
        assert_eq!(offset_of!(AudioTapSharedState, kaud_port), 16);
        assert_eq!(offset_of!(AudioTapSharedState, active), 20);
        assert_eq!(offset_of!(AudioTapSharedState, sample_rate), 24);
        assert_eq!(offset_of!(AudioTapSharedState, channels), 28);
        assert_eq!(offset_of!(AudioTapSharedState, packets_sent), 32);
        assert_eq!(offset_of!(AudioTapSharedState, frames_captured), 40);
        assert_eq!(offset_of!(AudioTapSharedState, silenced_buffers), 48);
        assert_eq!(size_of::<AudioTapSharedState>(), 56);
    }

    #[test]
    fn reattach_preserves_dll_telemetry_and_bumps_host_generation() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: `SharedVirtInputState` consists solely of atomic integers where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(0x1111, 100, 200);
        assert!(shm.is_valid());
        assert_eq!(shm.host_generation.load(Ordering::Acquire), 1);

        // Simulate attached DLL state and one queued/popped event
        shm.dll_attached.store(1, Ordering::Release);
        shm.hooks_installed_mask.store(0x1FFFF, Ordering::Release);
        shm.dll_generation.store(1, Ordering::Release);
        shm.set_key_down(0x41, true);
        assert!(shm.push_event(VirtInputEvent::new(EVT_KEY_DOWN, 0x41, 0, 0)));
        assert!(shm.pop_event().is_some());

        // Host detaches then re-attaches to same PID with a new HWND
        shm.active.store(0, Ordering::Release);
        shm.detach_requested.store(1, Ordering::Release);
        let gen2 = shm.prepare_reattach(0x2222, 300, 400);
        assert_eq!(gen2, 2);
        assert_eq!(shm.host_generation.load(Ordering::Acquire), 2);
        assert_eq!(shm.detach_requested.load(Ordering::Acquire), 0);
        assert_eq!(shm.active.load(Ordering::Acquire), 1);
        assert_eq!(shm.target_hwnd.load(Ordering::Acquire), 0x2222);
        assert_eq!(shm.cursor_screen_x.load(Ordering::Acquire), 300);
        assert_eq!(shm.cursor_screen_y.load(Ordering::Acquire), 400);
        assert_eq!(shm.read_key_state(0x41), 0);
        // Critical: DLL-owned flags and ring cursors must remain intact across re-attach!
        assert_eq!(shm.dll_attached.load(Ordering::Acquire), 1);
        assert_eq!(shm.hooks_installed_mask.load(Ordering::Acquire), 0x1FFFF);
        assert_eq!(shm.ring_write_idx.load(Ordering::Acquire), 1);
        assert_eq!(shm.ring_read_idx.load(Ordering::Acquire), 1);
    }

    #[test]
    fn ring_buffer_fifo_and_normalized_q16_roundtrip() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: All fields are atomics where all-zero bit pattern is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(0xABCD, 0, 0);

        let e1 = VirtInputEvent::with_flags(
            EVT_MOUSE_MOVE,
            EVT_FLAG_COORD_NORMALIZED_Q16,
            encode_normalized_q16(0.5),
            encode_normalized_q16(0.25),
            0,
        );
        let e2 = VirtInputEvent::new(EVT_MOUSE_DOWN, 10, 20, BTN_LEFT);
        assert!(shm.push_event(e1));
        assert!(shm.push_event(e2));
        assert!(shm.has_pending_events());
        assert_eq!(shm.pop_event(), Some(e1));
        assert_eq!(shm.pop_event(), Some(e2));
        assert_eq!(shm.pop_event(), None);
        assert!(!shm.has_pending_events());

        assert_eq!(decode_normalized_q16(encode_normalized_q16(0.0), 1000), 0);
        assert_eq!(decode_normalized_q16(encode_normalized_q16(0.5), 1000), 500);
        assert_eq!(decode_normalized_q16(encode_normalized_q16(1.0), 1000), 999);
        assert_eq!(decode_normalized_q16(0, 1920), 0);
        assert_eq!(decode_normalized_q16(32_768, 1920), 960);
        assert_eq!(decode_normalized_q16(65_535, 1920), 1919);
        assert_eq!(decode_normalized_q16(-10, 1000), 0);
        assert_eq!(decode_normalized_q16(100_000, 1000), 999);
        assert_eq!(decode_normalized_q16(65_535, 1), 0);
        assert_eq!(decode_normalized_q16(65_535, 0), 0);
        assert_eq!(decode_normalized_q16(65_535, -8), 0);
        assert_eq!(decode_normalized_q16(0, 2), 0);
        assert_eq!(decode_normalized_q16(32_768, 2), 1);
        assert_eq!(decode_normalized_q16(65_535, 2), 1);
        assert_eq!(
            shm_name_with_prefix(DEFAULT_IPC_PREFIX, 42),
            "Local\\VirtInput_42"
        );
        assert_eq!(
            event_name_with_prefix(DEFAULT_IPC_PREFIX, 42),
            "Local\\VirtInputEvt_42"
        );
        assert_eq!(
            audio_shm_name_with_prefix(DEFAULT_IPC_PREFIX, 42),
            "Local\\VirtInputAudio_42"
        );
        assert_eq!(shm_name_with_prefix("Custom", 7), "Local\\Custom_7");
    }

    #[test]
    fn audio_tap_shared_state_lifecycle() {
        let mut mem = MaybeUninit::<AudioTapSharedState>::zeroed();
        // SAFETY: All fields are atomics where all-zero bit pattern is valid.
        let aud = unsafe { mem.assume_init_mut() };
        aud.init_fresh(true, true, 0);
        assert!(aud.is_valid());
        assert_eq!(aud.enabled.load(Ordering::Acquire), 1);
        assert_eq!(aud.mute_local_speaker.load(Ordering::Acquire), 1);
        assert_eq!(
            aud.kaud_port.load(Ordering::Acquire),
            u32::from(KAUD_DEFAULT_PORT)
        );

        aud.configure(true, false, 4567);
        assert_eq!(aud.mute_local_speaker.load(Ordering::Acquire), 0);
        assert_eq!(aud.kaud_port.load(Ordering::Acquire), 4567);

        aud.disable();
        assert_eq!(aud.enabled.load(Ordering::Acquire), 0);
        assert_eq!(aud.mute_local_speaker.load(Ordering::Acquire), 0);
    }

    #[test]
    fn key_latch_consumes_once_per_press_and_aliases_modifiers() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: All fields are atomics where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(0x1234, 0, 0);

        assert!(!shm.consume_key_latched(0x41));
        shm.set_key_down(0x41, true);
        assert!(shm.consume_key_latched(0x41));
        assert!(!shm.consume_key_latched(0x41));

        // Release does not re-latch; pressing again re-latches
        shm.set_key_down(0x41, false);
        assert!(!shm.consume_key_latched(0x41));
        shm.set_key_down(0x41, true);
        shm.set_key_down(0x41, false);
        assert!(shm.consume_key_latched(0x41));
        assert!(!shm.consume_key_latched(0x41));

        // Modifier alias: RSHIFT (0xA1) latches VK_SHIFT (0x10)
        shm.set_key_down(0xA1, true);
        assert!(shm.consume_key_latched(0x10));
        assert!(!shm.consume_key_latched(0xA1));
    }

    #[test]
    fn gamepad_4_slots_pack_unpack_boundaries_and_vibration_roundtrip() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: All fields are atomics where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(0x1234, 0, 0);

        for i in 0..XUSER_MAX_COUNT {
            assert!(!shm.is_gamepad_connected(i));
            assert_eq!(shm.read_gamepad_state(i), None);
        }
        assert_eq!(shm.read_gamepad_state(4), None);

        let extreme_min = GamepadState {
            buttons: GAMEPAD_BTN_A | GAMEPAD_BTN_GUIDE | GAMEPAD_BTN_DPAD_UP,
            left_trigger: 0,
            right_trigger: 255,
            thumb_lx: i16::MIN,
            thumb_ly: i16::MAX,
            thumb_rx: -12345,
            thumb_ry: 23456,
        };
        let extreme_max = GamepadState {
            buttons: 0xFFFF,
            left_trigger: 255,
            right_trigger: 128,
            thumb_lx: i16::MAX,
            thumb_ly: i16::MIN,
            thumb_rx: i16::MIN,
            thumb_ry: i16::MAX,
        };

        shm.set_gamepad_state(0, extreme_min);
        shm.set_gamepad_state(3, extreme_max);
        assert!(shm.is_gamepad_connected(0));
        assert!(!shm.is_gamepad_connected(1));
        assert!(!shm.is_gamepad_connected(2));
        assert!(shm.is_gamepad_connected(3));

        let (p0, s0) = shm.read_gamepad_state(0).expect("slot 0 connected");
        let (p3, s3) = shm.read_gamepad_state(3).expect("slot 3 connected");
        assert!(p0 >= 1 && p3 >= 1);
        assert_eq!(s0, extreme_min);
        assert_eq!(s3, extreme_max);

        // Vibration feedback write & read
        shm.write_gamepad_vibration(0, 45000, 12345);
        let vib0 = shm.read_gamepad_vibration(0);
        assert_eq!(vib0.left_motor_speed, 45000);
        assert_eq!(vib0.right_motor_speed, 12345);
        assert_eq!(vib0.seq, 1);
        assert_eq!(shm.read_gamepad_vibration(3), GamepadVibration::default());

        // Neutral reset preserves connection state
        shm.reset_all_gamepads_neutral();
        let (p0_after, s0_after) = shm.read_gamepad_state(0).expect("still connected");
        assert!(p0_after > p0);
        assert_eq!(s0_after, GamepadState::neutral());

        // Disconnect clears connection state cleanly
        shm.set_gamepad_connected(0, false);
        assert_eq!(shm.read_gamepad_state(0), None);
        assert!(shm.is_gamepad_connected(3));
        shm.disconnect_all_gamepads();
        assert_eq!(shm.read_gamepad_state(3), None);
    }

    #[test]
    fn bitmask_constants_have_distinct_expected_abi_positions() {
        assert_eq!(EVT_FLAG_COORD_SPACE_MASK, 0x0003);
        assert_eq!(EVT_FLAG_SYSKEY, 0x0004);
        assert_eq!(EVT_FLAG_UNICHAR, 0x0008);
        assert_eq!(EVT_FLAG_USE_LIVE_CURSOR, 0x0010);
        assert_eq!(
            EVT_FLAG_USE_LIVE_CURSOR
                & (EVT_FLAG_COORD_SPACE_MASK | EVT_FLAG_SYSKEY | EVT_FLAG_UNICHAR),
            0
        );

        assert_eq!(SHM_FLAG_SPOOF_WINDOW_VISIBILITY, 1);
        assert_eq!(SHM_FLAG_ROUTE_CHILD_WINDOWS, 2);

        let masks: [(u32, u32); 24] = [
            (HOOK_MASK_GET_FOREGROUND, 0),
            (HOOK_MASK_GET_ACTIVE, 1),
            (HOOK_MASK_GET_FOCUS, 2),
            (HOOK_MASK_GET_CURSOR_POS, 3),
            (HOOK_MASK_GET_PHYS_CURSOR_POS, 4),
            (HOOK_MASK_SET_CURSOR_POS, 5),
            (HOOK_MASK_CLIP_CURSOR, 6),
            (HOOK_MASK_GET_CLIP_CURSOR, 7),
            (HOOK_MASK_GET_ASYNC_KEY_STATE, 8),
            (HOOK_MASK_GET_KEY_STATE, 9),
            (HOOK_MASK_GET_KEYBOARD_STATE, 10),
            (HOOK_MASK_GET_RAW_INPUT_DATA, 11),
            (HOOK_MASK_WINDOW_FROM_POINT, 12),
            (HOOK_MASK_TRACK_MOUSE_EVENT, 13),
            (HOOK_MASK_SET_CAPTURE, 14),
            (HOOK_MASK_GET_CAPTURE, 15),
            (HOOK_MASK_RELEASE_CAPTURE, 16),
            (HOOK_MASK_WASAPI_AUDIO_TAP, 17),
            (HOOK_MASK_GET_MESSAGE_POS, 18),
            (HOOK_MASK_GET_RAW_INPUT_BUFFER, 19),
            (HOOK_MASK_IS_WINDOW_VISIBLE, 20),
            (HOOK_MASK_IS_ICONIC, 21),
            (HOOK_MASK_XINPUT, 22),
            (HOOK_MASK_DINPUT, 23),
        ];
        let mut union = 0u32;
        for (mask, bit) in masks {
            assert_eq!(mask, 1u32.checked_shl(bit).expect("valid bit"));
            assert_eq!(union & mask, 0, "duplicate hook mask bit {bit}");
            union |= mask;
        }
        assert_eq!(union, (1u32 << 24) - 1);
    }

    #[test]
    fn shared_state_and_audio_validation_reject_invalid_magic_or_version() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: All fields are atomics where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        assert!(!shm.is_valid());
        shm.magic.store(SHM_MAGIC, Ordering::Release);
        assert!(!shm.is_valid());
        shm.magic.store(0, Ordering::Release);
        shm.version.store(SHM_VERSION, Ordering::Release);
        assert!(!shm.is_valid());
        shm.magic.store(SHM_MAGIC, Ordering::Release);
        assert!(shm.is_valid());

        let mut aud_mem = MaybeUninit::<AudioTapSharedState>::zeroed();
        // SAFETY: All fields are atomics where all-zero is valid.
        let aud = unsafe { aud_mem.assume_init_mut() };
        assert!(!aud.is_valid());
        aud.magic.store(AUDIO_SHM_MAGIC, Ordering::Release);
        assert!(!aud.is_valid());
        aud.magic.store(0, Ordering::Release);
        aud.version.store(AUDIO_SHM_VERSION, Ordering::Release);
        assert!(!aud.is_valid());

        // Disabled audio tap must never mute local speakers even if requested
        aud.init_fresh(false, true, 5000);
        assert!(aud.is_valid());
        assert_eq!(aud.enabled.load(Ordering::Acquire), 0);
        assert_eq!(aud.mute_local_speaker.load(Ordering::Acquire), 0);
        assert_eq!(aud.kaud_port.load(Ordering::Acquire), 5000);

        // Port 0 falls back to KAUD_DEFAULT_PORT in configure()
        aud.configure(true, true, 0);
        assert_eq!(aud.enabled.load(Ordering::Acquire), 1);
        assert_eq!(aud.mute_local_speaker.load(Ordering::Acquire), 1);
        assert_eq!(
            aud.kaud_port.load(Ordering::Acquire),
            u32::from(KAUD_DEFAULT_PORT)
        );
    }

    #[test]
    fn key_state_toggle_modifier_aliasing_and_bounds_behave_per_win32_semantics() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: All fields are atomics where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(0x1234, 0, 0);

        // Out-of-bounds VKs are safe no-ops / zero
        shm.set_key_down(256, true);
        assert_eq!(shm.read_key_state(-1), 0);
        assert_eq!(shm.read_key_state(256), 0);
        assert!(!shm.consume_key_latched(-1));
        assert!(!shm.consume_key_latched(256));

        // Down/up toggles bit 0x01 on each down edge while preserving toggle across release
        assert_eq!(shm.read_key_state(0x41), 0x00);
        shm.set_key_down(0x41, true);
        assert_eq!(shm.read_key_state(0x41), 0x81);
        shm.set_key_down(0x41, false);
        assert_eq!(shm.read_key_state(0x41), 0x01);
        shm.set_key_down(0x41, true);
        assert_eq!(shm.read_key_state(0x41), 0x80);
        shm.set_key_down(0x41, false);
        assert_eq!(shm.read_key_state(0x41), 0x00);

        // Full bidirectional L/R modifier aliasing for Shift, Ctrl, and Alt
        for (generic, left, right) in [
            (0x10i32, 0xA0i32, 0xA1i32),
            (0x11, 0xA2, 0xA3),
            (0x12, 0xA4, 0xA5),
        ] {
            shm.clear_all_keys();
            // Generic down -> visible on L and R, latches both L and R via alias
            shm.set_key_down(generic as usize, true);
            assert_eq!(shm.read_key_state(left) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(right) & 0x80, 0x80);
            assert!(shm.consume_key_latched(left));
            assert!(!shm.consume_key_latched(right));

            shm.clear_all_keys();
            // Left down only -> visible on generic, NOT on right
            shm.set_key_down(left as usize, true);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(right) & 0x80, 0);
            assert!(shm.consume_key_latched(generic));
            assert!(!shm.consume_key_latched(generic));

            // Right down only -> visible on generic, NOT on left
            shm.clear_all_keys();
            shm.set_key_down(right as usize, true);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(left) & 0x80, 0);
            assert!(shm.consume_key_latched(generic));
            assert!(!shm.consume_key_latched(generic));

            // Both L and R down simultaneously -> generic must still see 0x80 (catches | -> ^)
            shm.clear_all_keys();
            shm.set_key_down(left as usize, true);
            shm.set_key_down(right as usize, true);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0x80);
            // Both direct generic and left down -> read_key_state still 0x80 (catches direct | mapped -> ^)
            shm.set_key_down(generic as usize, true);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0x80);
        }
    }

    #[test]
    fn ring_buffer_handles_full_capacity_and_wraparound_and_hwnd_roundtrip() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: All fields are atomics where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(0x1234, 0, 0);

        // Fill ring completely (128 slots); 129th push must fail
        for i in 0..EVENT_RING_CAP {
            let evt = VirtInputEvent::new(EVT_KEY_DOWN, i as i32, (i * 3) as i32, 0);
            assert!(shm.push_event(evt), "push {i} failed");
        }
        assert!(!shm.push_event(VirtInputEvent::new(EVT_KEY_DOWN, 999, 0, 0)));

        // Drain half and push again to exercise wrap-around across all bit positions
        for i in 0..(EVENT_RING_CAP / 2) {
            let popped = shm.pop_event().expect("expected event");
            assert_eq!(popped.arg0, i as i32);
            assert_eq!(popped.arg1, (i * 3) as i32);
        }
        for i in EVENT_RING_CAP..(EVENT_RING_CAP + EVENT_RING_CAP / 2) {
            let evt = VirtInputEvent::new(EVT_KEY_UP, i as i32, (i * 5) as i32, 1);
            assert!(shm.push_event(evt), "wrap push {i} failed");
        }
        for i in (EVENT_RING_CAP / 2)..(EVENT_RING_CAP + EVENT_RING_CAP / 2) {
            let popped = shm.pop_event().expect("expected wrapped event");
            assert_eq!(popped.arg0, i as i32);
        }
        assert_eq!(shm.pop_event(), None);

        // HWND conversion round-trips cleanly
        for hwnd in [0isize, 1, 0x001A_04B2, -1isize] {
            let raw = hwnd_to_u64(hwnd);
            assert_eq!(raw, hwnd as usize as u64);
            assert_eq!(u64_to_hwnd(raw), hwnd);
        }
    }

    #[test]
    fn gamepad_packet_numbers_disconnect_cleanup_and_vibration_seq_are_exact() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: All fields are atomics where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(0x1234, 0, 0);

        // Connecting slot 1 directly starts packet_number at 1 with neutral state
        shm.set_gamepad_connected(1, true);
        let (p1, st1) = shm.read_gamepad_state(1).expect("slot 1 connected");
        assert_eq!(p1, 1);
        assert_eq!(st1, GamepadState::neutral());

        // Writing state bumps packet_number to 2 and preserves exact values
        let active = GamepadState {
            buttons: GAMEPAD_BTN_A | GAMEPAD_BTN_X,
            left_trigger: 120,
            right_trigger: 240,
            thumb_lx: 1234,
            thumb_ly: -5678,
            thumb_rx: 9012,
            thumb_ry: -3456,
        };
        shm.set_gamepad_state(1, active);
        let (p2, st2) = shm.read_gamepad_state(1).expect("slot 1 active");
        assert_eq!(p2, 2);
        assert_eq!(st2, active);

        // Resetting slot 1 bumps packet_number to 3 and keeps it connected
        shm.reset_gamepad(1);
        let (p3, st3) = shm.read_gamepad_state(1).expect("slot 1 reset");
        assert_eq!(p3, 3);
        assert_eq!(st3, GamepadState::neutral());

        // Resetting a disconnected slot (slot 2) must NOT connect it
        shm.reset_gamepad(2);
        assert!(!shm.is_gamepad_connected(2));
        assert_eq!(shm.read_gamepad_state(2), None);

        // Re-confirming connected=true must NOT wipe active gamepad inputs
        shm.set_gamepad_state(1, active);
        let (p4, _) = shm.read_gamepad_state(1).expect("slot 1 before reconnect");
        assert_eq!(p4, 4);
        shm.set_gamepad_connected(1, true);
        let (p5, st5) = shm.read_gamepad_state(1).expect("slot 1 still active");
        assert_eq!(p5, 5);
        assert_eq!(st5, active);

        // Disconnecting slot 1 clears word0/word1 so reconnecting returns neutral state
        shm.set_gamepad_connected(1, false);
        assert_eq!(shm.read_gamepad_state(1), None);
        shm.set_gamepad_connected(1, true);
        let (p7, st7) = shm.read_gamepad_state(1).expect("slot 1 reconnected");
        assert_eq!(p7, 7);
        assert_eq!(st7, GamepadState::neutral());

        // Vibration sequence increments monotonically on consecutive writes
        shm.write_gamepad_vibration(1, 1000, 2000);
        let v1 = shm.read_gamepad_vibration(1);
        assert_eq!(v1.left_motor_speed, 1000);
        assert_eq!(v1.right_motor_speed, 2000);
        assert_eq!(v1.seq, 1);

        shm.write_gamepad_vibration(1, 3000, 4000);
        let v2 = shm.read_gamepad_vibration(1);
        assert_eq!(v2.left_motor_speed, 3000);
        assert_eq!(v2.right_motor_speed, 4000);
        assert_eq!(v2.seq, 2);
    }

    #[test]
    fn gamepad_seqlock_rejects_odd_header_and_prevents_torn_reads_under_contention() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let shm = Arc::new({
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where all-zero is valid.
            let s = unsafe { mem.assume_init_mut() };
            s.init_fresh(0x1234, 0, 0);
            // SAFETY: Same reason; move initialized SharedVirtInputState out.
            unsafe { mem.assume_init() }
        });

        let state_a = GamepadState {
            buttons: GAMEPAD_BTN_A | GAMEPAD_BTN_START,
            left_trigger: 11,
            right_trigger: 22,
            thumb_lx: 1111,
            thumb_ly: 2222,
            thumb_rx: 3333,
            thumb_ry: 4444,
        };
        let state_b = GamepadState {
            buttons: GAMEPAD_BTN_B | GAMEPAD_BTN_Y,
            left_trigger: 200,
            right_trigger: 250,
            thumb_lx: -1111,
            thumb_ly: -2222,
            thumb_rx: -3333,
            thumb_ry: -4444,
        };

        // Permanently odd header (in-flight / crashed writer) must never return torn data or hang
        shm.set_gamepad_state(0, state_a);
        let prev = shm.ext_reserved[0].load(Ordering::Acquire);
        assert_eq!(prev & 1, 0, "committed seqlock header must be even");
        shm.ext_reserved[0].store(prev | 1, Ordering::Release);
        assert_eq!(shm.read_gamepad_state(0), None);
        shm.ext_reserved[0].store(prev, Ordering::Release);
        assert_eq!(shm.read_gamepad_state(0), Some((1, state_a)));

        // Concurrent writer/reader stress: zero torn reads, strictly monotonic packet_number,
        // and connection bit must remain stable during in-flight odd-header updates (both
        // connected slot 0 and disconnected slot 1).
        let done = Arc::new(AtomicBool::new(false));
        let w_shm = Arc::clone(&shm);
        let w_done = Arc::clone(&done);
        let writer = std::thread::spawn(move || {
            for i in 0..40_000u32 {
                w_shm.set_gamepad_state(0, if i & 1 == 0 { state_a } else { state_b });
                w_shm.set_gamepad_connected(1, false);
            }
            w_done.store(true, Ordering::Release);
        });

        let mut prev_pkt = 0u32;
        let mut prev_state: Option<GamepadState> = None;
        let mut reads = 0u32;
        while !done.load(Ordering::Acquire) || reads < 100 {
            assert!(
                shm.is_gamepad_connected(0),
                "connected slot 0 must never appear disconnected mid-write"
            );
            assert!(
                !shm.is_gamepad_connected(1),
                "disconnected slot 1 must never appear connected mid-write"
            );
            let (pkt, st) = shm
                .read_gamepad_state(0)
                .expect("connected slot 0 must never read None during seqlock writes");
            assert!(
                st == state_a || st == state_b,
                "torn gamepad state read: {st:?}"
            );
            assert!(
                pkt >= prev_pkt,
                "packet_number went backwards: {pkt} < {prev_pkt}"
            );
            if let Some(last) = prev_state
                && st != last
            {
                assert!(
                    pkt > prev_pkt,
                    "state changed without packet_number bump: {pkt} == {prev_pkt}"
                );
            }
            prev_pkt = pkt;
            prev_state = Some(st);
            reads += 1;
        }
        writer.join().expect("writer thread panicked");
        assert!(reads >= 100);
    }

    #[test]
    fn gamepad_seqlock_multi_writer_prevents_torn_reads_and_resurrection() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let shm = Arc::new({
            let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
            // SAFETY: All fields are atomics where all-zero is valid.
            let s = unsafe { mem.assume_init_mut() };
            s.init_fresh(0x1234, 0, 0);
            // SAFETY: Same reason; move initialized SharedVirtInputState out.
            unsafe { mem.assume_init() }
        });

        let state_a = GamepadState {
            buttons: GAMEPAD_BTN_A | GAMEPAD_BTN_LEFT_SHOULDER,
            left_trigger: 17,
            right_trigger: 34,
            thumb_lx: 12_345,
            thumb_ly: -23_456,
            thumb_rx: 21_111,
            thumb_ry: -31_111,
        };
        let state_b = GamepadState {
            buttons: GAMEPAD_BTN_B | GAMEPAD_BTN_RIGHT_SHOULDER,
            left_trigger: 210,
            right_trigger: 245,
            thumb_lx: -12_345,
            thumb_ly: 23_456,
            thumb_rx: -21_111,
            thumb_ry: 31_111,
        };
        let neutral = GamepadState::neutral();

        shm.set_gamepad_state(0, state_a);

        let writer_a_done = Arc::new(AtomicBool::new(false));
        let stop_writer_b = Arc::new(AtomicBool::new(false));

        // Writer A streams active gamepad state & connected refreshes on slot 0.
        let wa_shm = Arc::clone(&shm);
        let wa_done = Arc::clone(&writer_a_done);
        let writer_a = std::thread::spawn(move || {
            for i in 0..30_000u32 {
                wa_shm.set_gamepad_state(0, if i & 1 == 0 { state_a } else { state_b });
                if (i & 63) == 0 {
                    wa_shm.set_gamepad_connected(0, true);
                }
            }
            wa_done.store(true, Ordering::Release);
        });

        // Writer B concurrently hammers neutral resets (simulating DLL EVT_RELEASE_ALL).
        let wb_shm = Arc::clone(&shm);
        let wb_stop = Arc::clone(&stop_writer_b);
        let writer_b = std::thread::spawn(move || {
            while !wb_stop.load(Ordering::Acquire) {
                wb_shm.reset_all_gamepads_neutral();
            }
        });

        // Phase 1: Reader verifies zero torn frames & monotonic packet_number under 2 writers.
        let mut prev_pkt = 0u32;
        let mut prev_state: Option<GamepadState> = None;
        let mut valid_reads = 0u32;
        while !writer_a_done.load(Ordering::Acquire) || valid_reads < 200 {
            assert!(
                shm.is_gamepad_connected(0),
                "slot 0 must stay connected during active multi-writer contention"
            );
            if let Some((pkt, st)) = shm.read_gamepad_state(0) {
                assert!(
                    st == state_a || st == state_b || st == neutral,
                    "torn gamepad frame under 2-writer contention: {st:?}"
                );
                assert!(
                    pkt >= prev_pkt,
                    "packet_number went backwards: {pkt} < {prev_pkt}"
                );
                if let Some(last) = prev_state
                    && st != last
                {
                    assert!(
                        pkt > prev_pkt,
                        "state changed without packet_number bump: {pkt} == {prev_pkt}"
                    );
                }
                prev_pkt = pkt;
                prev_state = Some(st);
                valid_reads += 1;
            }
        }
        writer_a.join().expect("writer A panicked");
        assert!(valid_reads >= 200);

        // Phase 2: Repeatedly race disconnect_all_gamepads() against Writer B's continuous
        // reset_all_gamepads_neutral() and verify zero resurrection after every disconnect.
        for cycle in 0..250u32 {
            shm.set_gamepad_state(0, state_a);
            shm.set_gamepad_state(3, state_b);
            for _ in 0..(cycle & 7) {
                core::hint::spin_loop();
            }
            if (cycle & 15) == 0 {
                std::thread::yield_now();
            }
            shm.disconnect_all_gamepads();
            for _ in 0..64 {
                assert!(
                    !shm.is_gamepad_connected(0) && !shm.is_gamepad_connected(3),
                    "disconnected controller resurrected on cycle {cycle}"
                );
                assert_eq!(shm.read_gamepad_state(0), None);
                assert_eq!(shm.read_gamepad_state(3), None);
            }
        }

        stop_writer_b.store(true, Ordering::Release);
        writer_b.join().expect("writer B panicked");

        for idx in 0..XUSER_MAX_COUNT {
            assert!(!shm.is_gamepad_connected(idx));
            assert_eq!(shm.read_gamepad_state(idx), None);
            assert_eq!(
                shm.ext_reserved[(idx as usize) * 4].load(Ordering::Acquire) & 1,
                0,
                "slot {idx} header left odd"
            );
        }
    }

    #[test]
    fn gamepad_seqlock_recovers_from_stale_odd_header_without_deadlock() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: All fields are atomics where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(0x1234, 0, 0);

        let state_a = GamepadState {
            buttons: GAMEPAD_BTN_A,
            left_trigger: 10,
            right_trigger: 20,
            thumb_lx: 1000,
            thumb_ly: 2000,
            thumb_rx: 3000,
            thumb_ry: 4000,
        };
        let state_b = GamepadState {
            buttons: GAMEPAD_BTN_Y | GAMEPAD_BTN_START,
            left_trigger: 99,
            right_trigger: 199,
            thumb_lx: -5000,
            thumb_ly: 6000,
            thumb_rx: -7000,
            thumb_ry: 8000,
        };

        // 1. Stale odd header recovered by set_gamepad_state publishes clean state_b after timeout.
        shm.set_gamepad_state(0, state_a);
        let prev = shm.ext_reserved[0].load(Ordering::Acquire);
        shm.ext_reserved[0].store(prev | 1, Ordering::Release);
        shm.ext_reserved[1].store(0xDEAD_BEEF_CAFE_BABE, Ordering::Relaxed);
        shm.ext_reserved[2].store(0x1234_5678, Ordering::Relaxed);

        let started = std::time::Instant::now();
        shm.set_gamepad_state(0, state_b);
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(30),
            "stale-odd recovery must wait for the timeout before preempting"
        );
        assert_eq!(shm.ext_reserved[0].load(Ordering::Acquire) & 1, 0);
        let (pkt, st) = shm.read_gamepad_state(0).expect("recovered slot 0");
        assert!(pkt > 1);
        assert_eq!(st, state_b);

        // 2. Stale odd header recovered by set_gamepad_connected(true) zeroes torn words.
        let prev = shm.ext_reserved[0].load(Ordering::Acquire);
        shm.ext_reserved[0].store(prev | 1, Ordering::Release);
        shm.ext_reserved[1].store(0xDEAD_BEEF_CAFE_BABE, Ordering::Relaxed);
        shm.ext_reserved[2].store(0x1234_5678, Ordering::Relaxed);

        shm.set_gamepad_connected(0, true);
        assert_eq!(shm.ext_reserved[0].load(Ordering::Acquire) & 1, 0);
        let (pkt2, st2) = shm.read_gamepad_state(0).expect("recovered neutral slot 0");
        assert!(pkt2 > pkt);
        assert_eq!(st2, GamepadState::neutral());

        // 3. Stale odd header (connected) recovered by reset_gamepad preserves connected=true & neutralizes.
        shm.set_gamepad_state(0, state_b);
        let prev = shm.ext_reserved[0].load(Ordering::Acquire);
        shm.ext_reserved[0].store(prev | 1, Ordering::Release);
        shm.ext_reserved[1].store(0xDEAD_BEEF_CAFE_BABE, Ordering::Relaxed);
        shm.ext_reserved[2].store(0x1234_5678, Ordering::Relaxed);

        shm.reset_gamepad(0);
        assert_eq!(shm.ext_reserved[0].load(Ordering::Acquire) & 1, 0);
        assert!(shm.is_gamepad_connected(0));
        let (pkt3, st3) = shm
            .read_gamepad_state(0)
            .expect("reset_gamepad must preserve connected on stale-odd recovery");
        assert!(pkt3 > pkt2);
        assert_eq!(st3, GamepadState::neutral());

        // 4. Stale odd header recovered by disconnect_all_gamepads clears slot cleanly.
        let prev = shm.ext_reserved[0].load(Ordering::Acquire);
        shm.ext_reserved[0].store(prev | 1, Ordering::Release);
        shm.disconnect_all_gamepads();
        assert_eq!(shm.ext_reserved[0].load(Ordering::Acquire) & 1, 0);
        assert!(!shm.is_gamepad_connected(0));
        assert_eq!(shm.read_gamepad_state(0), None);

        // 5. Stale odd header (disconnected) recovered by reset_gamepad must NOT resurrect connected.
        let prev_disc = shm.ext_reserved[0].load(Ordering::Acquire);
        assert_eq!(prev_disc >> 32, 0);
        shm.ext_reserved[0].store(prev_disc | 1, Ordering::Release);
        shm.reset_gamepad(0);
        assert_eq!(shm.ext_reserved[0].load(Ordering::Acquire) & 1, 0);
        assert!(
            !shm.is_gamepad_connected(0),
            "reset_gamepad must not resurrect disconnected slot during stale-odd recovery"
        );
        assert_eq!(shm.read_gamepad_state(0), None);
    }

    #[test]
    fn modifier_aliasing_single_layer_matrix() {
        let mut mem = MaybeUninit::<SharedVirtInputState>::zeroed();
        // SAFETY: All fields are atomics where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(0x1234, 0, 0);

        for (generic, left, right) in [
            (0x10i32, 0xA0i32, 0xA1i32), // Shift
            (0x11, 0xA2, 0xA3),          // Control
            (0x12, 0xA4, 0xA5),          // Alt (Menu)
        ] {
            // 1. Left only: lights up left + generic, never right; right does not steal latch
            shm.clear_all_keys();
            shm.set_key_down(left as usize, true);
            assert_eq!(shm.read_key_state(left) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(right), 0);
            assert!(!shm.consume_key_latched(right));
            assert!(shm.consume_key_latched(left));
            assert!(!shm.consume_key_latched(generic));

            // 2. Right only: lights up right + generic, never left; left does not steal latch
            shm.clear_all_keys();
            shm.set_key_down(right as usize, true);
            assert_eq!(shm.read_key_state(right) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(left), 0);
            assert!(!shm.consume_key_latched(left));
            assert!(shm.consume_key_latched(generic));
            assert!(!shm.consume_key_latched(right));

            // 3. Hold both L+R, drain latches, release L -> R and generic stay down, zero false latch
            shm.clear_all_keys();
            shm.set_key_down(left as usize, true);
            shm.set_key_down(right as usize, true);
            assert!(shm.consume_key_latched(generic));
            assert!(!shm.consume_key_latched(left));
            assert!(!shm.consume_key_latched(right));

            shm.set_key_down(left as usize, false);
            assert_eq!(shm.read_key_state(left) & 0x80, 0);
            assert_eq!(shm.read_key_state(right) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0x80);
            assert!(!shm.consume_key_latched(generic));
            assert!(!shm.consume_key_latched(left));
            assert!(!shm.consume_key_latched(right));

            shm.set_key_down(right as usize, false);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0);

            // 4. Generic written directly lights up generic, left, and right
            shm.clear_all_keys();
            shm.set_key_down(generic as usize, true);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(left) & 0x80, 0x80);
            assert_eq!(shm.read_key_state(right) & 0x80, 0x80);
            shm.set_key_down(generic as usize, false);
            assert_eq!(shm.read_key_state(generic) & 0x80, 0);
            assert_eq!(shm.read_key_state(left) & 0x80, 0);
            assert_eq!(shm.read_key_state(right) & 0x80, 0);
        }
    }
}
