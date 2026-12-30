//! Multi-session isolated virtual input host controller (`VirtInputSession`).

use crate::config::{AttachConfig, CoordSpace, MouseButton, TimingProfile, VirtInputStatus};
use crate::error::VirtInputError;
use crate::guard::check_anticheat_guard;
use crate::win32;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use virt_input_protocol::audio::AudioTapSharedState;
use virt_input_protocol::{
    EVT_ACTIVATE_WINDOW, EVT_CHAR, EVT_FLAG_SYSKEY, EVT_FLAG_UNICHAR, EVT_KEY_DOWN, EVT_KEY_UP,
    EVT_MOUSE_DBLCLK, EVT_MOUSE_DOWN, EVT_MOUSE_HWHEEL, EVT_MOUSE_MOVE, EVT_MOUSE_UP,
    EVT_MOUSE_WHEEL, EVT_RAW_MOUSE_DELTA, EVT_RELEASE_ALL, EVT_RETARGET_HWND, GamepadState,
    GamepadVibration, SharedVirtInputState, VirtInputEvent, XUSER_MAX_COUNT, encode_normalized_q16,
    hwnd_to_u64, u64_to_hwnd,
};

/// Encodes a Unicode Rust string into UTF-16 `EVT_CHAR` events (including UTF-16 surrogate pairs
/// for supplementary plane characters such as emoji).
pub fn encode_unicode_text_events(text: &str) -> Vec<VirtInputEvent> {
    let mut out = Vec::with_capacity(text.len());
    for unit in text.encode_utf16() {
        out.push(VirtInputEvent::new(EVT_CHAR, i32::from(unit), 1, 0));
    }
    out
}

/// Resolves `(scan_code, is_extended)` consistently for standard keys and left/right modifiers.
#[inline]
pub(crate) fn key_scan_and_ext(vk: u16) -> (i32, i32) {
    match vk {
        0xA1 => (0x36, 0), // VK_RSHIFT
        0xA3 => (0x1D, 1), // VK_RCONTROL (E0)
        0xA5 => (0x38, 1), // VK_RMENU (E0)
        _ => {
            let scan = win32::map_vk_to_scan(vk) as i32;
            let ext = i32::from(matches!(
                vk,
                0x21..=0x28 | 0x2D | 0x2E | 0x5B | 0x5C | 0x5D | 0x6F | 0x90
            ));
            (scan, ext)
        }
    }
}

/// Builds the deterministic `(VirtInputEvent, wait_after_ms)` schedule for a virtual mouse drag.
pub fn build_mouse_drag_sequence(
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    button: MouseButton,
    coord_space: CoordSpace,
    timing: TimingProfile,
) -> Vec<(VirtInputEvent, u64)> {
    let p = timing.params();
    let steps = p.drag_steps.max(1);
    let flags = coord_space.to_event_flags();
    let btn = button.to_protocol_button();
    let btn_mask = button.to_mk_mask();

    let mut seq = Vec::with_capacity(steps + 3);
    seq.push((
        VirtInputEvent::with_flags(EVT_MOUSE_MOVE, flags, x0, y0, 0),
        p.drag_hover_ms,
    ));
    seq.push((
        VirtInputEvent::with_flags(EVT_MOUSE_DOWN, flags, x0, y0, btn),
        p.drag_down_hold_ms,
    ));
    for step in 1..=steps {
        let t = step as f32 / steps as f32;
        let xi = (x0 as f32 + (x1 - x0) as f32 * t).round() as i32;
        let yi = (y0 as f32 + (y1 - y0) as f32 * t).round() as i32;
        let wait_ms = if step == steps {
            p.drag_end_settle_ms
        } else {
            p.drag_step_delay_ms
        };
        seq.push((
            VirtInputEvent::with_flags(EVT_MOUSE_MOVE, flags, xi, yi, btn_mask),
            wait_ms,
        ));
    }
    seq.push((
        VirtInputEvent::with_flags(EVT_MOUSE_UP, flags, x1, y1, btn),
        0,
    ));
    seq
}

/// Builds the deterministic `(VirtInputEvent, wait_after_ms)` schedule for a virtual mouse click
/// with optional modifier VKs.
pub fn build_mouse_click_sequence(
    x: i32,
    y: i32,
    button: MouseButton,
    mod_vks: &[u16],
    coord_space: CoordSpace,
    timing: TimingProfile,
) -> Vec<(VirtInputEvent, u64)> {
    let p = timing.params();
    let flags = coord_space.to_event_flags();
    let btn = button.to_protocol_button();
    let mut seq = Vec::with_capacity(mod_vks.len() * 2 + 3);

    for (idx, &vk) in mod_vks.iter().enumerate() {
        let scan = win32::map_vk_to_scan(vk) as i32;
        let wait = if idx + 1 == mod_vks.len() {
            p.click_modifier_settle_ms
        } else {
            10.min(p.click_modifier_settle_ms)
        };
        seq.push((VirtInputEvent::new(EVT_KEY_DOWN, vk as i32, scan, 0), wait));
    }
    seq.push((
        VirtInputEvent::with_flags(EVT_MOUSE_MOVE, flags, x, y, 0),
        p.click_hover_ms,
    ));
    seq.push((
        VirtInputEvent::with_flags(EVT_MOUSE_DOWN, flags, x, y, btn),
        p.click_hold_ms,
    ));
    seq.push((
        VirtInputEvent::with_flags(EVT_MOUSE_UP, flags, x, y, btn),
        if mod_vks.is_empty() {
            0
        } else {
            p.click_modifier_release_delay_ms
        },
    ));
    for &vk in mod_vks.iter().rev() {
        let scan = win32::map_vk_to_scan(vk) as i32;
        seq.push((VirtInputEvent::new(EVT_KEY_UP, vk as i32, scan, 0), 0));
    }
    seq
}

struct SessionHandles {
    h_map: isize,
    h_event: isize,
    shm_ptr: *mut SharedVirtInputState,
    audio_h_map: isize,
    audio_shm_ptr: *mut AudioTapSharedState,
}

impl SessionHandles {
    fn shm(&self) -> Option<&SharedVirtInputState> {
        if self.shm_ptr.is_null() {
            None
        } else {
            // SAFETY: `shm_ptr` stays mapped while `SessionHandles` is owned under the session
            // mutex and is cleared before `close_shm_mapping` unmaps it.
            Some(unsafe { &*self.shm_ptr })
        }
    }

    fn audio_shm(&self) -> Option<&AudioTapSharedState> {
        if self.audio_shm_ptr.is_null() {
            None
        } else {
            // SAFETY: `audio_shm_ptr` stays mapped while `SessionHandles` is owned under the
            // session mutex and is cleared before `close_audio_shm_mapping` unmaps it.
            Some(unsafe { &*self.audio_shm_ptr })
        }
    }

    fn close_all(&mut self) {
        if !self.audio_shm_ptr.is_null() || self.audio_h_map != 0 {
            let ptr = self.audio_shm_ptr;
            let h = self.audio_h_map;
            self.audio_shm_ptr = std::ptr::null_mut();
            self.audio_h_map = 0;
            win32::close_audio_shm_mapping(ptr, h);
        }
        if !self.shm_ptr.is_null() || self.h_map != 0 || self.h_event != 0 {
            let ptr = self.shm_ptr;
            let hm = self.h_map;
            let he = self.h_event;
            self.shm_ptr = std::ptr::null_mut();
            self.h_map = 0;
            self.h_event = 0;
            win32::close_shm_mapping(ptr, hm, he);
        }
    }
}

/// Independent isolated virtual input session bound to one target Windows process/window.
///
/// Multiple `VirtInputSession` instances can coexist concurrently targeting different processes
/// without interfering with one another or the host OS cursor/keyboard/focus.
pub struct VirtInputSession {
    pid: u32,
    hwnd: AtomicIsize,
    dll_path: String,
    timing: TimingProfile,
    coord_space: CoordSpace,
    heartbeat_stale_ms: u64,
    detached: AtomicBool,
    events_sent: AtomicU64,
    /// Serializes host-side SPSC ring writes and protects `SessionHandles` lifetime.
    handles: Mutex<SessionHandles>,
}

// SAFETY: Raw pointers inside `SessionHandles` point to atomic shared-memory structs and are only
// dereferenced while holding `self.handles` mutex.
unsafe impl Send for VirtInputSession {}
// SAFETY: All interior state is synchronized via atomics or `self.handles` mutex.
unsafe impl Sync for VirtInputSession {}

impl VirtInputSession {
    /// Runs the configured anti-cheat guard, maps (or re-attaches to) v3 shared memory, injects
    /// the hook DLL if not yet resident, completes the generation handshake, and activates
    /// isolated virtual input.
    pub fn attach(config: AttachConfig) -> Result<Self, VirtInputError> {
        if config.pid == 0 || config.hwnd == 0 {
            return Err(VirtInputError::InvalidTarget {
                pid: config.pid,
                hwnd: config.hwnd,
            });
        }

        // 1. Structural Anti-Cheat Guard BEFORE OpenProcess
        check_anticheat_guard(&config.guard_policy, config.exe_path.as_deref(), config.pid)?;

        // 2. Detect target architecture (x64 vs 32-bit WoW64) and resolve matching hook DLL
        let target_arch = win32::detect_process_arch(config.pid)?;
        let dll_path = win32::resolve_dll_path_for_arch(
            target_arch,
            config.dll_path.as_deref(),
            config.dll_path_x86.as_deref(),
        )?;

        // 3. Initial virtual cursor at target client center
        let (init_x, init_y) =
            win32::client_to_screen_norm(config.hwnd, 0.5, 0.5).unwrap_or((800, 450));

        // 4. Create or re-open shared memory & wake event
        let mapping = win32::create_or_open_shm_mapping(&config.ipc_prefix, config.pid)?;
        let feature_flags = config.shm_feature_flags();
        let (target_gen, need_inject) = {
            // SAFETY: `mapping.ptr` was just mapped with size `size_of::<SharedVirtInputState>()`.
            let shm = unsafe { &*mapping.ptr };
            if mapping.already_existed && shm.is_valid() {
                let dll_alive = shm.dll_attached.load(Ordering::Acquire) == 1
                    && Self::is_heartbeat_fresh_raw(shm, config.heartbeat_stale_ms).0;
                shm.reserved_flags.store(feature_flags, Ordering::Release);
                let next_gen = shm.prepare_reattach(hwnd_to_u64(config.hwnd), init_x, init_y);
                (next_gen, !dll_alive)
            } else {
                shm.init_fresh(hwnd_to_u64(config.hwnd), init_x, init_y);
                shm.reserved_flags.store(feature_flags, Ordering::Release);
                shm.active.store(1, Ordering::Release);
                (1u64, true)
            }
        };

        // 5. Optional separate AudioTapSharedState mapping (only when requested)
        let (audio_h_map, audio_shm_ptr) = if let Some(audio_cfg) = config.audio_tap {
            match win32::create_or_open_audio_shm_mapping(&config.ipc_prefix, config.pid) {
                Ok(amap) => {
                    // SAFETY: `amap.ptr` was just mapped with size `size_of::<AudioTapSharedState>()`.
                    let ashm = unsafe { &*amap.ptr };
                    if amap.already_existed && ashm.is_valid() {
                        ashm.configure(
                            audio_cfg.enabled,
                            audio_cfg.mute_local_speaker,
                            audio_cfg.kaud_port,
                        );
                    } else {
                        ashm.init_fresh(
                            audio_cfg.enabled,
                            audio_cfg.mute_local_speaker,
                            audio_cfg.kaud_port,
                        );
                    }
                    (amap.h_map, amap.ptr)
                }
                Err(e) => {
                    win32::close_shm_mapping(mapping.ptr, mapping.h_map, mapping.h_event);
                    return Err(e);
                }
            }
        } else {
            (0, std::ptr::null_mut())
        };

        let session = Self {
            pid: config.pid,
            hwnd: AtomicIsize::new(config.hwnd),
            dll_path: dll_path.to_string_lossy().into_owned(),
            timing: config.timing,
            coord_space: config.coord_space,
            heartbeat_stale_ms: config.heartbeat_stale_ms,
            detached: AtomicBool::new(false),
            events_sent: AtomicU64::new(0),
            handles: Mutex::new(SessionHandles {
                h_map: mapping.h_map,
                h_event: mapping.h_event,
                shm_ptr: mapping.ptr,
                audio_h_map,
                audio_shm_ptr,
            }),
        };

        // 6. Inject matching architecture DLL if not already resident & healthy in the target PID
        if need_inject {
            if let Err(e) = win32::inject_dll_for_arch(config.pid, target_arch, &dll_path) {
                session.detach_inner();
                return Err(e);
            }
        } else {
            session.signal_event();
        }

        // 7. Wait for DLL initialization & generation handshake
        let deadline = Instant::now() + Duration::from_millis(config.attach_timeout_ms.max(200));
        let mut ready = false;
        while Instant::now() < deadline {
            {
                let guard = session.handles.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(shm) = guard.shm()
                    && shm.dll_attached.load(Ordering::Acquire) == 1
                    && shm.dll_generation.load(Ordering::Acquire) >= target_gen
                    && shm.hook_heartbeat_ms.load(Ordering::Acquire) > 0
                {
                    ready = true;
                    break;
                }
                if guard.h_event != 0 {
                    win32::set_event(guard.h_event);
                }
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        if !ready {
            session.detach_inner();
            return Err(VirtInputError::AttachTimeout {
                pid: config.pid,
                timeout_ms: config.attach_timeout_ms,
            });
        }

        // 8. Trigger synthetic focus activation on the target window's UI thread
        let _ = session.push_event_internal(VirtInputEvent::new(EVT_ACTIVATE_WINDOW, 0, 0, 0));
        let settle = session.timing.params().activate_settle_ms;
        if settle > 0 {
            std::thread::sleep(Duration::from_millis(settle));
        }

        Ok(session)
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn hwnd(&self) -> isize {
        self.hwnd.load(Ordering::Acquire)
    }

    pub fn timing(&self) -> TimingProfile {
        self.timing
    }

    pub fn coord_space(&self) -> CoordSpace {
        self.coord_space
    }

    pub fn events_sent(&self) -> u64 {
        self.events_sent.load(Ordering::Relaxed)
    }

    /// Retargets active virtual input to another `HWND` inside the same target process.
    pub fn retarget_hwnd(&self, new_hwnd: isize) -> Result<(), VirtInputError> {
        if new_hwnd == 0 {
            return Err(VirtInputError::InvalidTarget {
                pid: self.pid,
                hwnd: new_hwnd,
            });
        }
        let raw = hwnd_to_u64(new_hwnd);
        {
            let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
            let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
            if !shm.is_valid() {
                return Err(VirtInputError::ShmInvalid);
            }
            shm.target_hwnd.store(raw, Ordering::Release);
        }
        self.hwnd.store(new_hwnd, Ordering::Release);
        self.push_event_counted(VirtInputEvent::new(
            EVT_RETARGET_HWND,
            (raw & 0xFFFF_FFFF) as u32 as i32,
            ((raw >> 32) & 0xFFFF_FFFF) as u32 as i32,
            0,
        ))?;
        let _ = self.push_event_counted(VirtInputEvent::new(EVT_ACTIVATE_WINDOW, 0, 0, 0));
        Ok(())
    }

    /// Returns `true` iff this session is attached, active, and its DLL heartbeat is fresh.
    pub fn is_active(&self) -> bool {
        if self.detached.load(Ordering::Acquire) {
            return false;
        }
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let Some(shm) = guard.shm() else {
            return false;
        };
        if !shm.is_valid() || shm.active.load(Ordering::Acquire) != 1 {
            return false;
        }
        Self::is_heartbeat_fresh_raw(shm, self.heartbeat_stale_ms).0
    }

    /// Returns `true` iff this session is active and currently targets `hwnd`.
    pub fn is_active_for(&self, hwnd: isize) -> bool {
        hwnd != 0 && self.hwnd() == hwnd && self.is_active()
    }

    /// Snapshots live session and DLL telemetry.
    pub fn status(&self) -> VirtInputStatus {
        let events_sent = self.events_sent.load(Ordering::Relaxed);
        if self.detached.load(Ordering::Acquire) {
            return VirtInputStatus {
                events_sent,
                ..Default::default()
            };
        }
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let Some(shm) = guard.shm() else {
            return VirtInputStatus {
                events_sent,
                ..Default::default()
            };
        };
        let (fresh, age_ms) = Self::is_heartbeat_fresh_raw(shm, self.heartbeat_stale_ms);
        let active = shm.is_valid() && shm.active.load(Ordering::Acquire) == 1;
        let (
            audio_tap_active,
            audio_tap_packets_sent,
            audio_tap_frames_captured,
            audio_tap_silenced_buffers,
            audio_tap_sample_rate,
            audio_tap_channels,
            host_speaker_silenced_by_audio_tap,
        ) = if let Some(ashm) = guard.audio_shm()
            && ashm.is_valid()
        {
            let enabled = ashm.enabled.load(Ordering::Acquire) == 1;
            let tap_act = fresh && enabled && ashm.active.load(Ordering::Acquire) == 1;
            let mute_on = ashm.mute_local_speaker.load(Ordering::Acquire) == 1;
            let silenced = ashm.silenced_buffers.load(Ordering::Relaxed);
            (
                tap_act,
                ashm.packets_sent.load(Ordering::Relaxed),
                ashm.frames_captured.load(Ordering::Relaxed),
                silenced,
                ashm.sample_rate.load(Ordering::Relaxed),
                ashm.channels.load(Ordering::Relaxed),
                tap_act && mute_on && silenced > 0,
            )
        } else {
            (false, 0, 0, 0, 0, 0, false)
        };

        VirtInputStatus {
            attached: fresh,
            active: fresh && active,
            pid: Some(self.pid),
            hwnd: Some(u64_to_hwnd(shm.target_hwnd.load(Ordering::Acquire))),
            events_sent,
            dll_events_processed: shm.injected_events_count.load(Ordering::Relaxed),
            hooks_installed_mask: shm.hooks_installed_mask.load(Ordering::Acquire),
            wndproc_subclassed: shm.wndproc_subclassed.load(Ordering::Acquire) == 1,
            dll_arch_bits: shm.dll_arch_bits.load(Ordering::Acquire),
            host_generation: shm.host_generation.load(Ordering::Acquire),
            dll_generation: shm.dll_generation.load(Ordering::Acquire),
            heartbeat_age_ms: age_ms,
            dll_path: Some(self.dll_path.clone()),
            audio_tap_active,
            audio_tap_packets_sent,
            audio_tap_frames_captured,
            audio_tap_silenced_buffers,
            audio_tap_sample_rate,
            audio_tap_channels,
            host_speaker_silenced_by_audio_tap,
        }
    }

    /// Sends a virtual key press or release (`WM_KEYDOWN` / `WM_KEYUP` + synthetic RawInput).
    pub fn send_key(&self, vk: u16, down: bool) -> Result<(), VirtInputError> {
        let (scan, ext) = key_scan_and_ext(vk);
        let kind = if down { EVT_KEY_DOWN } else { EVT_KEY_UP };
        self.push_event_counted(VirtInputEvent::new(kind, vk as i32, scan, ext))?;
        if down {
            let settle = self.timing.params().key_down_settle_ms;
            if settle > 0 {
                std::thread::sleep(Duration::from_millis(settle));
            }
        }
        Ok(())
    }

    /// Sends a virtual system key press or release (`WM_SYSKEYDOWN` / `WM_SYSKEYUP`).
    pub fn send_sys_key(&self, vk: u16, down: bool) -> Result<(), VirtInputError> {
        let (scan, ext) = key_scan_and_ext(vk);
        let kind = if down { EVT_KEY_DOWN } else { EVT_KEY_UP };
        self.push_event_counted(VirtInputEvent::with_flags(
            kind,
            EVT_FLAG_SYSKEY,
            vk as i32,
            scan,
            ext,
        ))?;
        if down {
            let settle = self.timing.params().key_down_settle_ms;
            if settle > 0 {
                std::thread::sleep(Duration::from_millis(settle));
            }
        }
        Ok(())
    }

    /// Sends a single UTF-16 code unit via `WM_CHAR`.
    pub fn send_char(&self, utf16_unit: u16) -> Result<(), VirtInputError> {
        self.push_event_counted(VirtInputEvent::new(EVT_CHAR, i32::from(utf16_unit), 1, 0))
    }

    /// Sends a Unicode scalar value directly via `WM_UNICHAR`.
    pub fn send_unichar(&self, ch: char) -> Result<(), VirtInputError> {
        self.push_event_counted(VirtInputEvent::with_flags(
            EVT_CHAR,
            EVT_FLAG_UNICHAR,
            ch as u32 as i32,
            1,
            0,
        ))
    }

    /// Sends an arbitrary UTF-8 string (ASCII, Japanese/CJK, emoji/surrogate pairs) as UTF-16
    /// `WM_CHAR` events.
    pub fn send_text_unicode(&self, text: &str) -> Result<(), VirtInputError> {
        for evt in encode_unicode_text_events(text) {
            self.push_event_counted(evt)?;
        }
        Ok(())
    }

    /// Moves the virtual cursor using this session's configured [`CoordSpace`].
    pub fn send_mouse_move(&self, x: i32, y: i32, buttons_mask: i32) -> Result<(), VirtInputError> {
        self.send_mouse_move_in(self.coord_space, x, y, buttons_mask)
    }

    /// Moves the virtual cursor using an explicit [`CoordSpace`].
    pub fn send_mouse_move_in(
        &self,
        space: CoordSpace,
        x: i32,
        y: i32,
        buttons_mask: i32,
    ) -> Result<(), VirtInputError> {
        self.push_event_counted(VirtInputEvent::with_flags(
            EVT_MOUSE_MOVE,
            space.to_event_flags(),
            x,
            y,
            buttons_mask,
        ))
    }

    /// Moves the virtual cursor to normalized `0.0..=1.0` client coordinates inside target DPI context.
    pub fn send_mouse_move_normalized(
        &self,
        nx: f32,
        ny: f32,
        buttons_mask: i32,
    ) -> Result<(), VirtInputError> {
        self.send_mouse_move_in(
            CoordSpace::Normalized,
            encode_normalized_q16(nx),
            encode_normalized_q16(ny),
            buttons_mask,
        )
    }

    /// Sends a single mouse button down or up event in the session's configured [`CoordSpace`].
    pub fn send_mouse_button(
        &self,
        x: i32,
        y: i32,
        button: MouseButton,
        down: bool,
    ) -> Result<(), VirtInputError> {
        let kind = if down { EVT_MOUSE_DOWN } else { EVT_MOUSE_UP };
        self.push_event_counted(VirtInputEvent::with_flags(
            kind,
            self.coord_space.to_event_flags(),
            x,
            y,
            button.to_protocol_button(),
        ))
    }

    /// Performs a paced virtual mouse click (hover -> down -> hold -> up).
    pub fn send_mouse_click(
        &self,
        x: i32,
        y: i32,
        button: MouseButton,
    ) -> Result<(), VirtInputError> {
        self.send_mouse_click_with_modifiers(x, y, button, &[])
    }

    /// Performs a paced virtual mouse click while holding optional modifier VKs, guaranteeing
    /// modifiers are released even on mid-sequence error.
    pub fn send_mouse_click_with_modifiers(
        &self,
        x: i32,
        y: i32,
        button: MouseButton,
        mod_vks: &[u16],
    ) -> Result<(), VirtInputError> {
        let p = self.timing.params();
        let flags = self.coord_space.to_event_flags();
        let mut pressed_mods: Vec<u16> = Vec::with_capacity(mod_vks.len());
        let mut err_opt: Option<VirtInputError> = None;

        for (idx, &vk) in mod_vks.iter().enumerate() {
            let scan = win32::map_vk_to_scan(vk) as i32;
            if let Err(e) =
                self.push_event_counted(VirtInputEvent::new(EVT_KEY_DOWN, vk as i32, scan, 0))
            {
                err_opt = Some(e);
                break;
            }
            pressed_mods.push(vk);
            let wait = if idx + 1 == mod_vks.len() {
                p.click_modifier_settle_ms
            } else {
                10.min(p.click_modifier_settle_ms)
            };
            if wait > 0 {
                std::thread::sleep(Duration::from_millis(wait));
            }
        }

        if err_opt.is_none() {
            let btn = button.to_protocol_button();
            let steps = [
                (
                    VirtInputEvent::with_flags(EVT_MOUSE_MOVE, flags, x, y, 0),
                    p.click_hover_ms,
                ),
                (
                    VirtInputEvent::with_flags(EVT_MOUSE_DOWN, flags, x, y, btn),
                    p.click_hold_ms,
                ),
                (
                    VirtInputEvent::with_flags(EVT_MOUSE_UP, flags, x, y, btn),
                    if pressed_mods.is_empty() {
                        0
                    } else {
                        p.click_modifier_release_delay_ms
                    },
                ),
            ];
            for (evt, wait_ms) in steps {
                if let Err(e) = self.push_event_counted(evt) {
                    err_opt = Some(e);
                    break;
                }
                if wait_ms > 0 {
                    std::thread::sleep(Duration::from_millis(wait_ms));
                }
            }
        }

        for &vk in pressed_mods.iter().rev() {
            let scan = win32::map_vk_to_scan(vk) as i32;
            let _ = self.push_event_counted(VirtInputEvent::new(EVT_KEY_UP, vk as i32, scan, 0));
        }

        match err_opt {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Performs a paced virtual mouse click at normalized `0.0..=1.0` client coordinates,
    /// resolved inside the target process's own DPI context.
    pub fn send_mouse_click_normalized(
        &self,
        nx: f32,
        ny: f32,
        button: MouseButton,
    ) -> Result<(), VirtInputError> {
        let p = self.timing.params();
        let flags = CoordSpace::Normalized.to_event_flags();
        let qx = encode_normalized_q16(nx);
        let qy = encode_normalized_q16(ny);
        let btn = button.to_protocol_button();
        self.push_event_counted(VirtInputEvent::with_flags(EVT_MOUSE_MOVE, flags, qx, qy, 0))?;
        if p.click_hover_ms > 0 {
            std::thread::sleep(Duration::from_millis(p.click_hover_ms));
        }
        self.push_event_counted(VirtInputEvent::with_flags(
            EVT_MOUSE_DOWN,
            flags,
            qx,
            qy,
            btn,
        ))?;
        if p.click_hold_ms > 0 {
            std::thread::sleep(Duration::from_millis(p.click_hold_ms));
        }
        self.push_event_counted(VirtInputEvent::with_flags(EVT_MOUSE_UP, flags, qx, qy, btn))
    }

    /// Performs a regular Win32 double-click (`WM_*BUTTONDBLCLK` followed by `WM_*BUTTONUP`),
    /// compatible with `CS_DBLCLKS` windows.
    pub fn send_mouse_double_click(
        &self,
        x: i32,
        y: i32,
        button: MouseButton,
    ) -> Result<(), VirtInputError> {
        let p = self.timing.params();
        let flags = self.coord_space.to_event_flags();
        let btn = button.to_protocol_button();
        self.push_event_counted(VirtInputEvent::with_flags(EVT_MOUSE_MOVE, flags, x, y, 0))?;
        if p.click_hover_ms > 0 {
            std::thread::sleep(Duration::from_millis(p.click_hover_ms));
        }
        self.push_event_counted(VirtInputEvent::with_flags(
            EVT_MOUSE_DBLCLK,
            flags,
            x,
            y,
            btn,
        ))?;
        if p.click_hold_ms > 0 {
            std::thread::sleep(Duration::from_millis(p.click_hold_ms));
        }
        self.push_event_counted(VirtInputEvent::with_flags(EVT_MOUSE_UP, flags, x, y, btn))
    }

    /// Performs a smooth interpolated virtual mouse drag.
    pub fn send_mouse_drag(
        &self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        button: MouseButton,
    ) -> Result<(), VirtInputError> {
        for (evt, wait_ms) in
            build_mouse_drag_sequence(x0, y0, x1, y1, button, self.coord_space, self.timing)
        {
            self.push_event_counted(evt)?;
            if wait_ms > 0 {
                std::thread::sleep(Duration::from_millis(wait_ms));
            }
        }
        Ok(())
    }

    /// Sends a relative raw mouse delta `(dx, dy)`.
    pub fn send_mouse_relative(&self, dx: i32, dy: i32) -> Result<(), VirtInputError> {
        self.push_event_counted(VirtInputEvent::new(EVT_RAW_MOUSE_DELTA, dx, dy, 0))
    }

    /// Sends a vertical wheel scroll (`delta_notches * 120`) at the current virtual cursor position.
    pub fn send_wheel(&self, delta_notches: i32) -> Result<(), VirtInputError> {
        let (cx, cy) = self.current_cursor_screen_pos();
        self.push_event_counted(VirtInputEvent::with_flags(
            EVT_MOUSE_WHEEL,
            CoordSpace::Screen.to_event_flags(),
            cx,
            cy,
            delta_notches.saturating_mul(120),
        ))
    }

    /// Sends a horizontal wheel scroll (`WM_MOUSEHWHEEL`, `delta_notches * 120`) at the current
    /// virtual cursor position.
    pub fn send_hwheel(&self, delta_notches: i32) -> Result<(), VirtInputError> {
        let (cx, cy) = self.current_cursor_screen_pos();
        self.push_event_counted(VirtInputEvent::with_flags(
            EVT_MOUSE_HWHEEL,
            CoordSpace::Screen.to_event_flags(),
            cx,
            cy,
            delta_notches.saturating_mul(120),
        ))
    }

    /// Sets whether isolated virtual XInput controller `user_index` (`0..4`) appears connected
    /// inside the target process.
    pub fn set_gamepad_connected(
        &self,
        user_index: u32,
        connected: bool,
    ) -> Result<(), VirtInputError> {
        if user_index >= XUSER_MAX_COUNT {
            return Err(VirtInputError::InvalidGamepadSlot { user_index });
        }
        if self.detached.load(Ordering::Acquire) {
            return Err(VirtInputError::AlreadyDetached);
        }
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
        if !shm.is_valid() {
            return Err(VirtInputError::ShmInvalid);
        }
        shm.set_gamepad_connected(user_index, connected);
        if guard.h_event != 0 {
            win32::set_event(guard.h_event);
        }
        Ok(())
    }

    /// Updates isolated virtual XInput controller `user_index` (`0..4`) with `state`, marking it
    /// connected and bumping its packet number.
    pub fn send_gamepad_state(
        &self,
        user_index: u32,
        state: GamepadState,
    ) -> Result<(), VirtInputError> {
        if user_index >= XUSER_MAX_COUNT {
            return Err(VirtInputError::InvalidGamepadSlot { user_index });
        }
        if self.detached.load(Ordering::Acquire) {
            return Err(VirtInputError::AlreadyDetached);
        }
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
        if !shm.is_valid() {
            return Err(VirtInputError::ShmInvalid);
        }
        if shm.active.load(Ordering::Acquire) != 1 {
            return Err(VirtInputError::Inactive);
        }
        shm.set_gamepad_state(user_index, state);
        self.events_sent.fetch_add(1, Ordering::Relaxed);
        if guard.h_event != 0 {
            win32::set_event(guard.h_event);
        }
        Ok(())
    }

    /// Resets virtual XInput controller `user_index` (`0..4`) to neutral inputs while preserving
    /// its connected state.
    pub fn reset_gamepad(&self, user_index: u32) -> Result<(), VirtInputError> {
        if user_index >= XUSER_MAX_COUNT {
            return Err(VirtInputError::InvalidGamepadSlot { user_index });
        }
        if self.detached.load(Ordering::Acquire) {
            return Err(VirtInputError::AlreadyDetached);
        }
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
        if !shm.is_valid() {
            return Err(VirtInputError::ShmInvalid);
        }
        shm.reset_gamepad(user_index);
        Ok(())
    }

    /// Reads the latest rumble motor speeds sent by the target process via `XInputSetState`.
    pub fn gamepad_vibration(&self, user_index: u32) -> Result<GamepadVibration, VirtInputError> {
        if user_index >= XUSER_MAX_COUNT {
            return Err(VirtInputError::InvalidGamepadSlot { user_index });
        }
        if self.detached.load(Ordering::Acquire) {
            return Err(VirtInputError::AlreadyDetached);
        }
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
        if !shm.is_valid() {
            return Err(VirtInputError::ShmInvalid);
        }
        Ok(shm.read_gamepad_vibration(user_index))
    }

    /// Releases all currently held virtual keys, mouse buttons, and resets connected virtual
    /// gamepads to neutral while keeping the session active.
    pub fn release_all(&self) -> Result<(), VirtInputError> {
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
        if !shm.is_valid() {
            return Err(VirtInputError::ShmInvalid);
        }
        shm.clear_all_keys();
        shm.reset_all_gamepads_neutral();
        let _ = shm.push_event(VirtInputEvent::new(EVT_RELEASE_ALL, 0, 0, 0));
        if guard.h_event != 0 {
            win32::set_event(guard.h_event);
        }
        Ok(())
    }

    /// Flips `active = 0`, disables audio tap, and releases all virtual keys while keeping
    /// telemetry readable until [`Self::detach`] / `Drop`.
    pub fn deactivate(&self) {
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ashm) = guard.audio_shm()
            && ashm.is_valid()
        {
            ashm.disable();
        }
        if let Some(shm) = guard.shm()
            && shm.is_valid()
        {
            shm.active.store(0, Ordering::Release);
            shm.clear_all_keys();
            shm.reset_all_gamepads_neutral();
            let _ = shm.push_event(VirtInputEvent::new(EVT_RELEASE_ALL, 0, 0, 0));
            if guard.h_event != 0 {
                win32::set_event(guard.h_event);
            }
        }
    }

    /// Explicitly detaches this session cleanly, transitioning the DLL back to passthrough mode
    /// while leaving the target process safe for future re-attachment.
    pub fn detach(self) {
        self.detach_inner();
    }

    fn detach_inner(&self) {
        if self.detached.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ashm) = guard.audio_shm()
            && ashm.is_valid()
        {
            ashm.disable();
        }
        if let Some(shm) = guard.shm()
            && shm.is_valid()
        {
            shm.active.store(0, Ordering::Release);
            shm.detach_requested.store(1, Ordering::Release);
            shm.clear_all_keys();
            shm.disconnect_all_gamepads();
            let _ = shm.push_event(VirtInputEvent::new(EVT_RELEASE_ALL, 0, 0, 0));
            if guard.h_event != 0 {
                win32::set_event(guard.h_event);
            }
        }
        guard.close_all();
    }

    fn signal_event(&self) {
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if guard.h_event != 0 {
            win32::set_event(guard.h_event);
        }
    }

    fn current_cursor_screen_pos(&self) -> (i32, i32) {
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(shm) = guard.shm() {
            return (
                shm.cursor_screen_x.load(Ordering::Acquire),
                shm.cursor_screen_y.load(Ordering::Acquire),
            );
        }
        (0, 0)
    }

    fn push_event_internal(&self, evt: VirtInputEvent) -> Result<(), VirtInputError> {
        if self.detached.load(Ordering::Acquire) {
            return Err(VirtInputError::AlreadyDetached);
        }
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
        if !shm.is_valid() {
            return Err(VirtInputError::ShmInvalid);
        }
        for _ in 0..20 {
            if shm.push_event(evt) {
                if guard.h_event != 0 {
                    win32::set_event(guard.h_event);
                }
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Err(VirtInputError::RingFull)
    }

    fn push_event_counted(&self, evt: VirtInputEvent) -> Result<(), VirtInputError> {
        if self.detached.load(Ordering::Acquire) {
            return Err(VirtInputError::AlreadyDetached);
        }
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
        if !shm.is_valid() {
            return Err(VirtInputError::ShmInvalid);
        }
        if shm.active.load(Ordering::Acquire) != 1 {
            return Err(VirtInputError::Inactive);
        }
        for _ in 0..20 {
            if shm.push_event(evt) {
                if guard.h_event != 0 {
                    win32::set_event(guard.h_event);
                }
                self.events_sent.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Err(VirtInputError::RingFull)
    }

    fn is_heartbeat_fresh_raw(shm: &SharedVirtInputState, stale_ms: u64) -> (bool, Option<u64>) {
        if shm.dll_attached.load(Ordering::Acquire) != 1 {
            return (false, None);
        }
        let hb = shm.hook_heartbeat_ms.load(Ordering::Acquire);
        if hb == 0 {
            return (false, None);
        }
        let now = win32::get_tick_count_64();
        let age = now.saturating_sub(hb);
        (age <= stale_ms, Some(age))
    }
}

impl Drop for VirtInputSession {
    fn drop(&mut self) {
        self.detach_inner();
    }
}
