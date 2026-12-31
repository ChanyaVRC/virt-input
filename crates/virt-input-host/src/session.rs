//! Multi-session isolated virtual input host controller (`VirtInputSession`).

use crate::config::{AttachConfig, CoordSpace, MouseButton, TimingProfile, VirtInputStatus};
use crate::error::VirtInputError;
use crate::guard::{check_anticheat_pre_open, check_anticheat_target_only};
use crate::win32;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use virt_input_protocol::audio::AudioTapSharedState;
use virt_input_protocol::{
    EVT_ACTIVATE_WINDOW, EVT_CHAR, EVT_FLAG_SYSKEY, EVT_FLAG_USE_LIVE_CURSOR, EVT_KEY_DOWN,
    EVT_KEY_UP, EVT_MOUSE_DBLCLK, EVT_MOUSE_DOWN, EVT_MOUSE_HWHEEL, EVT_MOUSE_MOVE, EVT_MOUSE_UP,
    EVT_MOUSE_WHEEL, EVT_RAW_MOUSE_DELTA, EVT_RELEASE_ALL, EVT_RETARGET_HWND, GamepadState,
    GamepadVibration, SharedVirtInputState, VirtInputEvent, XUSER_MAX_COUNT, hwnd_to_u64,
    u64_to_hwnd,
};

/// Tracks active `(pid, ipc_prefix)` sessions in this host process so two live sessions cannot
/// race on the same SPSC shared-memory ring buffer.
static ACTIVE_PIDS: OnceLock<Mutex<HashSet<(u32, String)>>> = OnceLock::new();

fn active_pids() -> &'static Mutex<HashSet<(u32, String)>> {
    ACTIVE_PIDS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn active_pid_key(pid: u32, ipc_prefix: &str) -> (u32, String) {
    (pid, ipc_prefix.to_ascii_lowercase())
}

pub(crate) fn release_active_pid(pid: u32, ipc_prefix: &str) {
    let mut set = active_pids().lock().unwrap_or_else(|p| p.into_inner());
    set.remove(&active_pid_key(pid, ipc_prefix));
}

/// RAII claim held during `VirtInputSession::attach` until handed off to the constructed session.
pub(crate) struct ActivePidClaim {
    key: Option<(u32, String)>,
}

impl ActivePidClaim {
    pub(crate) fn try_acquire(pid: u32, ipc_prefix: &str) -> Result<Self, VirtInputError> {
        let key = active_pid_key(pid, ipc_prefix);
        let mut set = active_pids().lock().unwrap_or_else(|p| p.into_inner());
        if !set.insert(key.clone()) {
            return Err(VirtInputError::ShmCreationFailed(format!(
                "active virtual input session already exists for PID {pid} (prefix '{ipc_prefix}')"
            )));
        }
        Ok(Self { key: Some(key) })
    }

    pub(crate) fn disarm(&mut self) {
        self.key = None;
    }
}

impl Drop for ActivePidClaim {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut set = active_pids().lock().unwrap_or_else(|p| p.into_inner());
            set.remove(&key);
        }
    }
}

/// Encodes a Unicode Rust string into UTF-16 `EVT_CHAR` events (including UTF-16 surrogate pairs
/// for supplementary plane characters such as emoji).
pub(crate) fn encode_unicode_text_events(text: &str) -> Vec<VirtInputEvent> {
    let mut out = Vec::with_capacity(text.len());
    for unit in text.encode_utf16() {
        out.push(VirtInputEvent::new(EVT_CHAR, i32::from(unit), 1, 0));
    }
    out
}

/// Clamps `delta_notches * 120` into the Win32 `i16` wheel delta range so large scrolls never wrap
/// and invert direction in the hook DLL.
#[inline]
pub(crate) fn clamp_wheel_delta(delta_notches: i32) -> i32 {
    delta_notches
        .saturating_mul(120)
        .clamp(i32::from(i16::MIN), i32::from(i16::MAX))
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
    let dx = f64::from(x1) - f64::from(x0);
    let dy = f64::from(y1) - f64::from(y0);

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
        let t = step as f64 / steps as f64;
        let xi = (f64::from(x0) + dx * t)
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
        let yi = (f64::from(y0) + dy * t)
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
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
        let (scan, ext) = key_scan_and_ext(vk);
        let wait = if idx + 1 == mod_vks.len() {
            p.click_modifier_settle_ms
        } else {
            10.min(p.click_modifier_settle_ms)
        };
        seq.push((
            VirtInputEvent::new(EVT_KEY_DOWN, vk as i32, scan, ext),
            wait,
        ));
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
        let (scan, ext) = key_scan_and_ext(vk);
        seq.push((VirtInputEvent::new(EVT_KEY_UP, vk as i32, scan, ext), 0));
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
    ipc_prefix: String,
    generation: u64,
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
        if config.pid == 0
            || config.hwnd == 0
            || !win32::hwnd_belongs_to_pid(config.hwnd, config.pid)
        {
            return Err(VirtInputError::InvalidTarget {
                pid: config.pid,
                hwnd: config.hwnd,
            });
        }

        // 1. Pre-OpenProcess anti-cheat checks (explicit exe name, running services & processes)
        check_anticheat_pre_open(&config.guard_policy, config.exe_path.as_deref())?;

        // 2. Claim (pid, ipc_prefix) in this host process to prevent same-PID SPSC ring races
        let mut pid_claim = ActivePidClaim::try_acquire(config.pid, &config.ipc_prefix)?;

        // 3. Pin target PID with query-limited rights first so anti-cheat checks run before any
        //    VM-write / remote-thread handle is opened.
        let query_handle = win32::ProcessHandle::open_query_limited(config.pid)?;
        if !win32::hwnd_belongs_to_pid(config.hwnd, config.pid) {
            return Err(VirtInputError::InvalidTarget {
                pid: config.pid,
                hwnd: config.hwnd,
            });
        }

        // 4. Target-specific anti-cheat checks using the pinned query handle
        let resolved_exe = config
            .exe_path
            .clone()
            .or_else(|| win32::query_process_image_path_handle(&query_handle));
        check_anticheat_target_only(&config.guard_policy, resolved_exe.as_deref(), config.pid)?;

        // 5. Detect target architecture (x64 vs 32-bit WoW64) via the SAME query handle and resolve DLL
        let target_arch = win32::detect_process_arch_handle(config.pid, &query_handle)?;
        let dll_path = win32::resolve_dll_path_for_arch(
            target_arch,
            config.dll_path.as_deref(),
            config.dll_path_x86.as_deref(),
        )?;

        // 6. Initial virtual cursor at target client center
        let (init_x, init_y) =
            win32::client_to_screen_norm(config.hwnd, 0.5, 0.5).unwrap_or((800, 450));

        // 7. Create or re-open shared memory & wake event (owner-only DACL + squat protection).
        //    Validate existing main SHM BEFORE mutating it so later setup errors never hijack a live DLL.
        let mapping = win32::create_or_open_shm_mapping(&config.ipc_prefix, config.pid)?;
        if mapping.already_existed {
            // SAFETY: `mapping.ptr` was just mapped with size `size_of::<SharedVirtInputState>()`.
            let shm = unsafe { &*mapping.ptr };
            if !shm.is_valid() || shm.dll_attached.load(Ordering::Acquire) == 0 {
                win32::close_shm_mapping(mapping.ptr, mapping.h_map, mapping.h_event);
                return Err(VirtInputError::ShmCreationFailed(format!(
                    "pre-existing shared memory for PID {} is invalid or unattached (possible IPC squat)",
                    config.pid
                )));
            }
        }

        // 8. Optional separate AudioTapSharedState mapping (validated BEFORE activating main SHM
        //    so an audio SHM failure on re-attach never leaves the resident DLL active unowned)
        let (audio_h_map, audio_shm_ptr) = if let Some(audio_cfg) = config.audio_tap {
            match win32::create_or_open_audio_shm_mapping(&config.ipc_prefix, config.pid) {
                Ok(amap) => {
                    // SAFETY: `amap.ptr` was just mapped with size `size_of::<AudioTapSharedState>()`.
                    let ashm = unsafe { &*amap.ptr };
                    if amap.already_existed {
                        if !ashm.is_valid() {
                            win32::close_audio_shm_mapping(amap.ptr, amap.h_map);
                            win32::close_shm_mapping(mapping.ptr, mapping.h_map, mapping.h_event);
                            return Err(VirtInputError::ShmCreationFailed(format!(
                                "pre-existing audio shared memory for PID {} is invalid (possible IPC squat)",
                                config.pid
                            )));
                        }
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

        let feature_flags = config.shm_feature_flags();
        let (target_gen, need_inject) = {
            // SAFETY: `mapping.ptr` was mapped with size `size_of::<SharedVirtInputState>()` and
            // validated above when `mapping.already_existed` is true.
            let shm = unsafe { &*mapping.ptr };
            if mapping.already_existed {
                let dll_alive = Self::is_heartbeat_fresh_raw(shm, config.heartbeat_stale_ms).0;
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

        // Hand off `ACTIVE_PIDS` ownership to `VirtInputSession::detach_inner`.
        pid_claim.disarm();
        let session = Self {
            pid: config.pid,
            ipc_prefix: config.ipc_prefix,
            generation: target_gen,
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

        // 9. Open full attach handle ONLY right before injection while `query_handle` remains open
        //    so the OS cannot recycle `config.pid` between anti-cheat checks and injection.
        if need_inject {
            let attach_handle = match win32::ProcessHandle::open_for_attach(config.pid) {
                Ok(h) => h,
                Err(e) => {
                    let _ = session.detach_inner();
                    return Err(e);
                }
            };
            if let Err(e) = win32::inject_dll_for_arch_handle(
                config.pid,
                &attach_handle,
                target_arch,
                &dll_path,
            ) {
                let _ = session.detach_inner();
                return Err(e);
            }
        } else {
            session.signal_event();
        }
        drop(query_handle);

        // 10. Wait for DLL initialization & generation handshake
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
            let _ = session.detach_inner();
            return Err(VirtInputError::AttachTimeout {
                pid: config.pid,
                timeout_ms: config.attach_timeout_ms,
            });
        }

        // 11. Trigger synthetic focus activation on the target window's UI thread
        let _ = session.push_event(
            VirtInputEvent::new(EVT_ACTIVATE_WINDOW, 0, 0, 0),
            false,
            false,
        );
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

    pub fn events_sent(&self) -> u64 {
        self.events_sent.load(Ordering::Relaxed)
    }

    /// Retargets active virtual input to another `HWND` inside the same target process.
    pub fn retarget_hwnd(&self, new_hwnd: isize) -> Result<(), VirtInputError> {
        if new_hwnd == 0 || !win32::hwnd_belongs_to_pid(new_hwnd, self.pid) {
            return Err(VirtInputError::InvalidTarget {
                pid: self.pid,
                hwnd: new_hwnd,
            });
        }
        let raw = hwnd_to_u64(new_hwnd);
        let evt = VirtInputEvent::new(
            EVT_RETARGET_HWND,
            (raw & 0xFFFF_FFFF) as u32 as i32,
            ((raw >> 32) & 0xFFFF_FFFF) as u32 as i32,
            0,
        );
        let mut pushed = false;
        for attempt in 0..20 {
            if self.detached.load(Ordering::Acquire) {
                return Err(VirtInputError::AlreadyDetached);
            }
            {
                let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
                let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
                if !shm.is_valid() {
                    return Err(VirtInputError::ShmInvalid);
                }
                if shm.host_generation.load(Ordering::Acquire) != self.generation {
                    return Err(VirtInputError::AlreadyDetached);
                }
                if shm.active.load(Ordering::Acquire) != 1 {
                    return Err(VirtInputError::Inactive);
                }
                if shm.push_event(evt) {
                    // Only overwrite `shm.target_hwnd` directly when the current consumer window is
                    // already gone; while alive, `EVT_RETARGET_HWND` drains prior events in FIFO
                    // order before updating `shm.target_hwnd`, subclassing `new_hwnd`, and handing
                    // off the SPSC ring consumer.
                    let active_target = u64_to_hwnd(shm.target_hwnd.load(Ordering::Acquire));
                    if active_target == 0 || !win32::hwnd_belongs_to_pid(active_target, self.pid) {
                        shm.target_hwnd.store(raw, Ordering::Release);
                    }
                    self.hwnd.store(new_hwnd, Ordering::Release);
                    if guard.h_event != 0 {
                        win32::set_event(guard.h_event);
                    }
                    self.events_sent.fetch_add(1, Ordering::Relaxed);
                    pushed = true;
                    break;
                }
            }
            if attempt + 1 < 20 {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        if !pushed {
            return Err(VirtInputError::RingFull);
        }
        let _ = self.push_event(
            VirtInputEvent::new(EVT_ACTIVATE_WINDOW, 0, 0, 0),
            true,
            true,
        );
        Ok(())
    }

    /// Waits up to `timeout` for all ring events enqueued prior to this call to be both popped and
    /// dispatched by the hook DLL's UI thread.
    ///
    /// Returns `true` when all prior events have been dispatched (or if this session is already
    /// detached, superseded, or invalid), or `false` if `timeout` elapsed with events still
    /// pending.
    pub fn wait_ring_drained(&self, timeout: Duration) -> bool {
        if self.detached.load(Ordering::Acquire) {
            return true;
        }
        let target_write = {
            let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
            let Some(shm) = guard.shm() else {
                return true;
            };
            if !shm.is_valid() || shm.host_generation.load(Ordering::Acquire) != self.generation {
                return true;
            }
            let w = shm.ring_write_idx.load(Ordering::Acquire);
            if shm.ring_read_idx.load(Ordering::Acquire) >= w
                && shm.injected_events_count.load(Ordering::Acquire) >= w
            {
                return true;
            }
            if guard.h_event != 0 {
                win32::set_event(guard.h_event);
            }
            w
        };

        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            std::thread::sleep(
                deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(5)),
            );
            if self.detached.load(Ordering::Acquire) {
                return true;
            }
            let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
            let Some(shm) = guard.shm() else {
                return true;
            };
            if !shm.is_valid() || shm.host_generation.load(Ordering::Acquire) != self.generation {
                return true;
            }
            if shm.ring_read_idx.load(Ordering::Acquire) >= target_write
                && shm.injected_events_count.load(Ordering::Acquire) >= target_write
            {
                return true;
            }
            if guard.h_event != 0 {
                win32::set_event(guard.h_event);
            }
        }
    }

    /// Returns `true` iff this session is attached, active, matches its generation, and has a fresh
    /// DLL heartbeat.
    pub fn is_active(&self) -> bool {
        if self.detached.load(Ordering::Acquire) {
            return false;
        }
        let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let Some(shm) = guard.shm() else {
            return false;
        };
        if !shm.is_valid()
            || shm.host_generation.load(Ordering::Acquire) != self.generation
            || shm.active.load(Ordering::Acquire) != 1
        {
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
        let owned_valid =
            shm.is_valid() && shm.host_generation.load(Ordering::Acquire) == self.generation;
        let (fresh, age_ms) = Self::is_heartbeat_fresh_raw(shm, self.heartbeat_stale_ms);
        let attached = owned_valid && fresh;
        let active = attached && shm.active.load(Ordering::Acquire) == 1;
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
            let tap_act = attached && enabled && ashm.active.load(Ordering::Acquire) == 1;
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
            attached,
            active,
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
        self.push_event(VirtInputEvent::new(kind, vk as i32, scan, ext), true, true)?;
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
        self.push_event(
            VirtInputEvent::with_flags(kind, EVT_FLAG_SYSKEY, vk as i32, scan, ext),
            true,
            true,
        )?;
        if down {
            let settle = self.timing.params().key_down_settle_ms;
            if settle > 0 {
                std::thread::sleep(Duration::from_millis(settle));
            }
        }
        Ok(())
    }

    /// Sends an arbitrary UTF-8 string (ASCII, Japanese/CJK, emoji/surrogate pairs) as UTF-16
    /// `WM_CHAR` events.
    pub fn send_text_unicode(&self, text: &str) -> Result<(), VirtInputError> {
        for evt in encode_unicode_text_events(text) {
            self.push_event(evt, true, true)?;
        }
        Ok(())
    }

    /// Moves the virtual cursor using this session's configured [`CoordSpace`].
    pub fn send_mouse_move(&self, x: i32, y: i32, buttons_mask: i32) -> Result<(), VirtInputError> {
        self.push_event(
            VirtInputEvent::with_flags(
                EVT_MOUSE_MOVE,
                self.coord_space.to_event_flags(),
                x,
                y,
                buttons_mask,
            ),
            true,
            true,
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
        self.push_event(
            VirtInputEvent::with_flags(
                kind,
                self.coord_space.to_event_flags(),
                x,
                y,
                button.to_protocol_button(),
            ),
            true,
            true,
        )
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
    /// pressed button and modifiers are released best-effort even on mid-sequence error.
    pub fn send_mouse_click_with_modifiers(
        &self,
        x: i32,
        y: i32,
        button: MouseButton,
        mod_vks: &[u16],
    ) -> Result<(), VirtInputError> {
        let flags = self.coord_space.to_event_flags();
        let btn = button.to_protocol_button();
        let mut pressed_mods: Vec<u16> = Vec::with_capacity(mod_vks.len());
        let mut button_pressed = false;
        let mut err_opt: Option<VirtInputError> = None;

        for (evt, wait_ms) in
            build_mouse_click_sequence(x, y, button, mod_vks, self.coord_space, self.timing)
        {
            if let Err(e) = self.push_event(evt, true, true) {
                err_opt = Some(e);
                break;
            }
            match evt.kind {
                EVT_KEY_DOWN => pressed_mods.push(evt.arg0 as u16),
                EVT_KEY_UP => {
                    let vk = evt.arg0 as u16;
                    if let Some(pos) = pressed_mods.iter().rposition(|&m| m == vk) {
                        pressed_mods.remove(pos);
                    }
                }
                EVT_MOUSE_DOWN => button_pressed = true,
                EVT_MOUSE_UP => button_pressed = false,
                _ => {}
            }
            if wait_ms > 0 {
                std::thread::sleep(Duration::from_millis(wait_ms));
            }
        }

        if button_pressed {
            let _ = self.push_event(
                VirtInputEvent::with_flags(EVT_MOUSE_UP, flags, x, y, btn),
                false,
                false,
            );
        }
        for &vk in pressed_mods.iter().rev() {
            let (scan, ext) = key_scan_and_ext(vk);
            let _ = self.push_event(
                VirtInputEvent::new(EVT_KEY_UP, vk as i32, scan, ext),
                false,
                false,
            );
        }

        match err_opt {
            Some(e) => Err(e),
            None => Ok(()),
        }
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
        self.push_event(
            VirtInputEvent::with_flags(EVT_MOUSE_MOVE, flags, x, y, 0),
            true,
            true,
        )?;
        if p.click_hover_ms > 0 {
            std::thread::sleep(Duration::from_millis(p.click_hover_ms));
        }
        self.push_event(
            VirtInputEvent::with_flags(EVT_MOUSE_DBLCLK, flags, x, y, btn),
            true,
            true,
        )?;
        if p.click_hold_ms > 0 {
            std::thread::sleep(Duration::from_millis(p.click_hold_ms));
        }
        let up_evt = VirtInputEvent::with_flags(EVT_MOUSE_UP, flags, x, y, btn);
        if let Err(e) = self.push_event(up_evt, true, true) {
            let _ = self.push_event(up_evt, false, false);
            return Err(e);
        }
        Ok(())
    }

    /// Performs a smooth interpolated virtual mouse drag, releasing the pressed button best-effort
    /// if a mid-drag step fails after button-down was sent.
    pub fn send_mouse_drag(
        &self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        button: MouseButton,
    ) -> Result<(), VirtInputError> {
        let flags = self.coord_space.to_event_flags();
        let btn = button.to_protocol_button();
        let mut button_pressed = false;
        let mut last_x = x0;
        let mut last_y = y0;

        for (evt, wait_ms) in
            build_mouse_drag_sequence(x0, y0, x1, y1, button, self.coord_space, self.timing)
        {
            if let Err(e) = self.push_event(evt, true, true) {
                if button_pressed {
                    let _ = self.push_event(
                        VirtInputEvent::with_flags(EVT_MOUSE_UP, flags, last_x, last_y, btn),
                        false,
                        false,
                    );
                }
                return Err(e);
            }
            match evt.kind {
                EVT_MOUSE_DOWN => {
                    button_pressed = true;
                    last_x = evt.arg0;
                    last_y = evt.arg1;
                }
                EVT_MOUSE_MOVE => {
                    last_x = evt.arg0;
                    last_y = evt.arg1;
                }
                EVT_MOUSE_UP => {
                    button_pressed = false;
                }
                _ => {}
            }
            if wait_ms > 0 {
                std::thread::sleep(Duration::from_millis(wait_ms));
            }
        }
        Ok(())
    }

    /// Sends a relative raw mouse delta `(dx, dy)`.
    pub fn send_mouse_relative(&self, dx: i32, dy: i32) -> Result<(), VirtInputError> {
        self.push_event(
            VirtInputEvent::new(EVT_RAW_MOUSE_DELTA, dx, dy, 0),
            true,
            true,
        )
    }

    /// Sends a vertical wheel scroll (`delta_notches * 120`, clamped to `i16`) at the DLL's live
    /// virtual cursor position.
    pub fn send_wheel(&self, delta_notches: i32) -> Result<(), VirtInputError> {
        let (cx, cy) = self.current_cursor_screen_pos();
        self.push_event(
            VirtInputEvent::with_flags(
                EVT_MOUSE_WHEEL,
                CoordSpace::Screen.to_event_flags() | EVT_FLAG_USE_LIVE_CURSOR,
                cx,
                cy,
                clamp_wheel_delta(delta_notches),
            ),
            true,
            true,
        )
    }

    /// Sends a horizontal wheel scroll (`WM_MOUSEHWHEEL`, `delta_notches * 120`, clamped to `i16`)
    /// at the DLL's live virtual cursor position.
    pub fn send_hwheel(&self, delta_notches: i32) -> Result<(), VirtInputError> {
        let (cx, cy) = self.current_cursor_screen_pos();
        self.push_event(
            VirtInputEvent::with_flags(
                EVT_MOUSE_HWHEEL,
                CoordSpace::Screen.to_event_flags() | EVT_FLAG_USE_LIVE_CURSOR,
                cx,
                cy,
                clamp_wheel_delta(delta_notches),
            ),
            true,
            true,
        )
    }

    fn with_gamepad_shm<T>(
        &self,
        user_index: u32,
        require_active: bool,
        f: impl FnOnce(&SharedVirtInputState, isize) -> T,
    ) -> Result<T, VirtInputError> {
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
        if shm.host_generation.load(Ordering::Acquire) != self.generation {
            return Err(VirtInputError::AlreadyDetached);
        }
        if require_active && shm.active.load(Ordering::Acquire) != 1 {
            return Err(VirtInputError::Inactive);
        }
        Ok(f(shm, guard.h_event))
    }

    /// Sets whether isolated virtual XInput controller `user_index` (`0..4`) appears connected
    /// inside the target process.
    pub fn set_gamepad_connected(
        &self,
        user_index: u32,
        connected: bool,
    ) -> Result<(), VirtInputError> {
        self.with_gamepad_shm(user_index, false, |shm, h_event| {
            shm.set_gamepad_connected(user_index, connected);
            if h_event != 0 {
                win32::set_event(h_event);
            }
        })
    }

    /// Updates isolated virtual XInput controller `user_index` (`0..4`) with `state`, marking it
    /// connected and bumping its packet number.
    pub fn send_gamepad_state(
        &self,
        user_index: u32,
        state: GamepadState,
    ) -> Result<(), VirtInputError> {
        self.with_gamepad_shm(user_index, true, |shm, h_event| {
            shm.set_gamepad_state(user_index, state);
            self.events_sent.fetch_add(1, Ordering::Relaxed);
            if h_event != 0 {
                win32::set_event(h_event);
            }
        })
    }

    /// Resets virtual XInput controller `user_index` (`0..4`) to neutral inputs while preserving
    /// its connected state.
    pub fn reset_gamepad(&self, user_index: u32) -> Result<(), VirtInputError> {
        self.with_gamepad_shm(user_index, false, |shm, _| {
            shm.reset_gamepad(user_index);
        })
    }

    /// Reads the latest rumble motor speeds sent by the target process via `XInputSetState`.
    pub fn gamepad_vibration(&self, user_index: u32) -> Result<GamepadVibration, VirtInputError> {
        self.with_gamepad_shm(user_index, false, |shm, _| {
            shm.read_gamepad_vibration(user_index)
        })
    }

    /// Releases all currently held virtual keys, mouse buttons, and resets connected virtual
    /// gamepads to neutral while keeping the session active.
    pub fn release_all(&self) -> Result<(), VirtInputError> {
        if self.detached.load(Ordering::Acquire) {
            return Err(VirtInputError::AlreadyDetached);
        }
        {
            let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
            let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
            if !shm.is_valid() {
                return Err(VirtInputError::ShmInvalid);
            }
            if shm.host_generation.load(Ordering::Acquire) != self.generation {
                return Err(VirtInputError::AlreadyDetached);
            }
            shm.reset_all_gamepads_neutral();
        }
        self.push_event(VirtInputEvent::new(EVT_RELEASE_ALL, 0, 0, 0), false, false)
    }

    fn retry_push_release_all(&self, check_not_detached: bool) {
        for _ in 1..20 {
            std::thread::sleep(Duration::from_millis(2));
            if check_not_detached && self.detached.load(Ordering::Acquire) {
                return;
            }
            let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
            let Some(shm) = guard.shm() else {
                return;
            };
            if !shm.is_valid() || shm.host_generation.load(Ordering::Acquire) != self.generation {
                return;
            }
            let pushed = shm.push_event(VirtInputEvent::new(EVT_RELEASE_ALL, 0, 0, 0));
            if guard.h_event != 0 {
                win32::set_event(guard.h_event);
            }
            if pushed {
                return;
            }
        }
    }

    /// Flips `active = 0`, disables audio tap, and queues `EVT_RELEASE_ALL` while keeping
    /// telemetry readable until [`Self::detach`] / [`Self::detach_now`] / `Drop`.
    pub fn deactivate(&self) {
        if self.detached.load(Ordering::Acquire) {
            return;
        }
        let need_retry = {
            let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
            let is_current_gen = guard.shm().is_some_and(|shm| {
                shm.is_valid() && shm.host_generation.load(Ordering::Acquire) == self.generation
            });
            if !is_current_gen {
                return;
            }
            if let Some(ashm) = guard.audio_shm()
                && ashm.is_valid()
            {
                ashm.disable();
            }
            if let Some(shm) = guard.shm() {
                // Enqueue `EVT_RELEASE_ALL` before flipping `active = 0` under `self.handles` so
                // the ring already carries the release event when the DLL worker observes `active == 0`.
                let pushed = shm.push_event(VirtInputEvent::new(EVT_RELEASE_ALL, 0, 0, 0));
                shm.active.store(0, Ordering::Release);
                shm.reset_all_gamepads_neutral();
                if guard.h_event != 0 {
                    win32::set_event(guard.h_event);
                }
                !pushed
            } else {
                false
            }
        };
        if need_retry {
            self.retry_push_release_all(true);
        }
    }

    /// Explicitly detaches this session cleanly through a shared reference (e.g.
    /// `Arc<VirtInputSession>`), freeing the process-local active-PID slot immediately even if
    /// another thread still holds a clone.
    pub fn detach_now(&self) -> Result<(), VirtInputError> {
        if self.detach_inner() {
            Ok(())
        } else {
            Err(VirtInputError::AlreadyDetached)
        }
    }

    /// Explicitly detaches this session cleanly, transitioning the DLL back to passthrough mode
    /// while leaving the target process safe for future re-attachment.
    pub fn detach(self) {
        let _ = self.detach_inner();
    }

    fn detach_inner(&self) -> bool {
        if self.detached.swap(true, Ordering::AcqRel) {
            return false;
        }
        let need_retry = {
            let mut guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
            let is_current_gen = guard.shm().is_some_and(|shm| {
                shm.is_valid() && shm.host_generation.load(Ordering::Acquire) == self.generation
            });
            if is_current_gen {
                if let Some(ashm) = guard.audio_shm()
                    && ashm.is_valid()
                {
                    ashm.disable();
                }
                if let Some(shm) = guard.shm() {
                    // Enqueue `EVT_RELEASE_ALL` before flipping `active = 0` / `detach_requested = 1`
                    // under `self.handles` so the worker sees pending events immediately; retry if full.
                    let pushed = shm.push_event(VirtInputEvent::new(EVT_RELEASE_ALL, 0, 0, 0));
                    shm.active.store(0, Ordering::Release);
                    shm.detach_requested.store(1, Ordering::Release);
                    shm.disconnect_all_gamepads();
                    if guard.h_event != 0 {
                        win32::set_event(guard.h_event);
                    }
                    if pushed {
                        guard.close_all();
                        false
                    } else {
                        true
                    }
                } else {
                    guard.close_all();
                    false
                }
            } else {
                guard.close_all();
                false
            }
        };
        if need_retry {
            self.retry_push_release_all(false);
            let mut guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
            guard.close_all();
        }
        release_active_pid(self.pid, &self.ipc_prefix);
        true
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

    fn push_event(
        &self,
        evt: VirtInputEvent,
        require_active: bool,
        count_event: bool,
    ) -> Result<(), VirtInputError> {
        for attempt in 0..20 {
            if self.detached.load(Ordering::Acquire) {
                return Err(VirtInputError::AlreadyDetached);
            }
            {
                let guard = self.handles.lock().unwrap_or_else(|p| p.into_inner());
                let shm = guard.shm().ok_or(VirtInputError::AlreadyDetached)?;
                if !shm.is_valid() {
                    return Err(VirtInputError::ShmInvalid);
                }
                if shm.host_generation.load(Ordering::Acquire) != self.generation {
                    return Err(VirtInputError::AlreadyDetached);
                }
                if require_active && shm.active.load(Ordering::Acquire) != 1 {
                    return Err(VirtInputError::Inactive);
                }
                if shm.push_event(evt) {
                    if guard.h_event != 0 {
                        win32::set_event(guard.h_event);
                    }
                    if count_event {
                        self.events_sent.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(());
                }
            }
            if attempt + 1 < 20 {
                std::thread::sleep(Duration::from_millis(2));
            }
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
        let _ = self.detach_inner();
    }
}
