//! Lock-free, fixed-width virtual XInput gamepad state encoded inside
//! [`crate::SharedVirtInputState::ext_reserved`] (128 bytes = 4 controllers × 32 bytes).
//!
//! Zero change to `SharedVirtInputState` v3 binary size (`4,864` bytes) or field offsets.

use crate::SharedVirtInputState;
use core::sync::atomic::{Ordering, fence};

/// Maximum XInput controller slots (`0..4`).
pub const XUSER_MAX_COUNT: u32 = 4;

// Standard XInput `XINPUT_GAMEPAD.wButtons` bitmask constants.
pub const GAMEPAD_BTN_DPAD_UP: u16 = 0x0001;
pub const GAMEPAD_BTN_DPAD_DOWN: u16 = 0x0002;
pub const GAMEPAD_BTN_DPAD_LEFT: u16 = 0x0004;
pub const GAMEPAD_BTN_DPAD_RIGHT: u16 = 0x0008;
pub const GAMEPAD_BTN_START: u16 = 0x0010;
pub const GAMEPAD_BTN_BACK: u16 = 0x0020;
pub const GAMEPAD_BTN_LEFT_THUMB: u16 = 0x0040;
pub const GAMEPAD_BTN_RIGHT_THUMB: u16 = 0x0080;
pub const GAMEPAD_BTN_LEFT_SHOULDER: u16 = 0x0100;
pub const GAMEPAD_BTN_RIGHT_SHOULDER: u16 = 0x0200;
/// Xbox Guide button (exposed via `XInputGetStateEx` ordinal 100).
pub const GAMEPAD_BTN_GUIDE: u16 = 0x0400;
pub const GAMEPAD_BTN_A: u16 = 0x1000;
pub const GAMEPAD_BTN_B: u16 = 0x2000;
pub const GAMEPAD_BTN_X: u16 = 0x4000;
pub const GAMEPAD_BTN_Y: u16 = 0x8000;

const HEADER_CONNECTED_BIT: u64 = 1u64 << 32;
const WORDS_PER_USER: usize = 4;

/// Virtual XInput controller input snapshot matching Win32 `XINPUT_GAMEPAD`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GamepadState {
    /// Bitmask of `GAMEPAD_BTN_*` flags.
    pub buttons: u16,
    /// Left trigger pressure (`0..=255`).
    pub left_trigger: u8,
    /// Right trigger pressure (`0..=255`).
    pub right_trigger: u8,
    /// Left stick X axis (`-32768..=32767`).
    pub thumb_lx: i16,
    /// Left stick Y axis (`-32768..=32767`).
    pub thumb_ly: i16,
    /// Right stick X axis (`-32768..=32767`).
    pub thumb_rx: i16,
    /// Right stick Y axis (`-32768..=32767`).
    pub thumb_ry: i16,
}

impl GamepadState {
    /// Returns an all-neutral gamepad state (no buttons, zero triggers, centered sticks).
    #[inline]
    pub const fn neutral() -> Self {
        Self {
            buttons: 0,
            left_trigger: 0,
            right_trigger: 0,
            thumb_lx: 0,
            thumb_ly: 0,
            thumb_rx: 0,
            thumb_ry: 0,
        }
    }
}

/// Latest rumble motor speeds written by the target process via `XInputSetState`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GamepadVibration {
    pub left_motor_speed: u16,
    pub right_motor_speed: u16,
    /// Monotonic counter incremented on every `XInputSetState` call for this slot.
    pub seq: u32,
}

#[inline]
fn pack_word0(s: GamepadState) -> u64 {
    u64::from(s.buttons)
        | (u64::from(s.left_trigger) << 16)
        | (u64::from(s.right_trigger) << 24)
        | (u64::from(s.thumb_lx as u16) << 32)
        | (u64::from(s.thumb_ly as u16) << 48)
}

#[inline]
fn pack_word1(s: GamepadState) -> u64 {
    u64::from(s.thumb_rx as u16) | (u64::from(s.thumb_ry as u16) << 16)
}

#[inline]
fn unpack_state(w0: u64, w1: u64) -> GamepadState {
    GamepadState {
        buttons: (w0 & 0xFFFF) as u16,
        left_trigger: ((w0 >> 16) & 0xFF) as u8,
        right_trigger: ((w0 >> 24) & 0xFF) as u8,
        thumb_lx: ((w0 >> 32) & 0xFFFF) as u16 as i16,
        thumb_ly: ((w0 >> 48) & 0xFFFF) as u16 as i16,
        thumb_rx: (w1 & 0xFFFF) as u16 as i16,
        thumb_ry: ((w1 >> 16) & 0xFFFF) as u16 as i16,
    }
}

impl SharedVirtInputState {
    #[inline]
    fn gamepad_base(user_index: u32) -> Option<usize> {
        if user_index < XUSER_MAX_COUNT {
            Some((user_index as usize) * WORDS_PER_USER)
        } else {
            None
        }
    }

    fn write_gamepad_slot(&self, base: usize, connected: bool, words: Option<(u64, u64)>) {
        let prev = self.ext_reserved[base].load(Ordering::Acquire);
        let prev_seq = (prev as u32) & !1u32;
        let next_even = match prev_seq.wrapping_add(2) {
            0 => 2,
            n => n,
        };
        let next_hdr = u64::from(next_even) | if connected { HEADER_CONNECTED_BIT } else { 0 };
        if let Some((w0, w1)) = words {
            let odd_hdr = u64::from(prev_seq | 1) | (prev & HEADER_CONNECTED_BIT);
            self.ext_reserved[base].store(odd_hdr, Ordering::Release);
            fence(Ordering::Release);
            self.ext_reserved[base + 1].store(w0, Ordering::Relaxed);
            self.ext_reserved[base + 2].store(w1, Ordering::Relaxed);
        }
        self.ext_reserved[base].store(next_hdr, Ordering::Release);
    }

    /// Sets whether virtual controller slot `user_index` (`0..4`) is connected.
    pub fn set_gamepad_connected(&self, user_index: u32, connected: bool) {
        let Some(base) = Self::gamepad_base(user_index) else {
            return;
        };
        let words = (!connected).then_some((0, 0));
        self.write_gamepad_slot(base, connected, words);
    }

    /// Returns `true` iff virtual controller slot `user_index` (`0..4`) is connected.
    pub fn is_gamepad_connected(&self, user_index: u32) -> bool {
        let Some(base) = Self::gamepad_base(user_index) else {
            return false;
        };
        (self.ext_reserved[base].load(Ordering::Acquire) & HEADER_CONNECTED_BIT) != 0
    }

    /// Updates virtual controller slot `user_index` (`0..4`) with `state`, marking it connected
    /// and bumping `packet_number`.
    pub fn set_gamepad_state(&self, user_index: u32, state: GamepadState) {
        let Some(base) = Self::gamepad_base(user_index) else {
            return;
        };
        self.write_gamepad_slot(base, true, Some((pack_word0(state), pack_word1(state))));
    }

    /// Resets buttons, triggers, and sticks for `user_index` to neutral while keeping its
    /// `connected` flag intact.
    pub fn reset_gamepad(&self, user_index: u32) {
        let Some(base) = Self::gamepad_base(user_index) else {
            return;
        };
        let connected =
            (self.ext_reserved[base].load(Ordering::Acquire) & HEADER_CONNECTED_BIT) != 0;
        self.write_gamepad_slot(base, connected, Some((0, 0)));
    }

    /// Resets all 4 virtual controller slots to neutral inputs while preserving connection state.
    pub fn reset_all_gamepads_neutral(&self) {
        for idx in 0..XUSER_MAX_COUNT {
            if self.is_gamepad_connected(idx) {
                self.reset_gamepad(idx);
            }
        }
    }

    /// Disconnects and clears all 4 virtual controller slots (used on detach / reset).
    pub fn disconnect_all_gamepads(&self) {
        for idx in 0..XUSER_MAX_COUNT {
            let base = (idx as usize) * WORDS_PER_USER;
            self.write_gamepad_slot(base, false, Some((0, 0)));
            self.ext_reserved[base + 3].store(0, Ordering::Release);
        }
    }

    /// Reads `(packet_number, GamepadState)` for `user_index` (`0..4`) if connected.
    pub fn read_gamepad_state(&self, user_index: u32) -> Option<(u32, GamepadState)> {
        let base = Self::gamepad_base(user_index)?;
        for attempt in 0..512 {
            let h1 = self.ext_reserved[base].load(Ordering::Acquire);
            if (h1 & 1) != 0 {
                if attempt < 64 {
                    core::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
                continue;
            }
            if (h1 & HEADER_CONNECTED_BIT) == 0 {
                return None;
            }
            let w0 = self.ext_reserved[base + 1].load(Ordering::Relaxed);
            let w1 = self.ext_reserved[base + 2].load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let h2 = self.ext_reserved[base].load(Ordering::Relaxed);
            if h1 == h2 {
                let packet_number = ((h1 & 0xFFFF_FFFF) as u32) >> 1;
                return Some((packet_number, unpack_state(w0, w1)));
            }
            if attempt < 64 {
                core::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
        None
    }

    /// Records rumble motor speeds sent by the target process via `XInputSetState`.
    pub fn write_gamepad_vibration(&self, user_index: u32, left_motor: u16, right_motor: u16) {
        let Some(base) = Self::gamepad_base(user_index) else {
            return;
        };
        let prev = self.ext_reserved[base + 3].load(Ordering::Acquire);
        let next_seq = ((prev >> 32) as u32).wrapping_add(1).max(1);
        let packed =
            u64::from(left_motor) | (u64::from(right_motor) << 16) | (u64::from(next_seq) << 32);
        self.ext_reserved[base + 3].store(packed, Ordering::Release);
    }

    /// Reads the latest vibration motor speeds recorded for `user_index` (`0..4`).
    pub fn read_gamepad_vibration(&self, user_index: u32) -> GamepadVibration {
        let Some(base) = Self::gamepad_base(user_index) else {
            return GamepadVibration::default();
        };
        let raw = self.ext_reserved[base + 3].load(Ordering::Acquire);
        GamepadVibration {
            left_motor_speed: (raw & 0xFFFF) as u16,
            right_motor_speed: ((raw >> 16) & 0xFFFF) as u16,
            seq: (raw >> 32) as u32,
        }
    }
}
