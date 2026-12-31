//! Opt-in Pre-Mute WASAPI Audio Tap (`IAudioClient` / `IAudioRenderClient`) -> `KAUD` v1 UDP.
//!
//! Compiled ONLY when the `wasapi-audio-tap` Cargo feature is enabled so generic virtual-input
//! builds have zero `ole32` linkage, zero COM initialization, and zero UDP sender threads.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use virt_input_protocol::audio::{
    KAUD_FLAG_DLL_TAP, KAUD_FLAG_LOCAL_MUTED, KAUD_HEADER_LEN, KAUD_MAGIC, KAUD_VERSION,
};

/// Power-of-two capacity (~341 ms @ 48 kHz stereo) stored statically with zero heap allocation.
pub const AUDIO_TAP_RING_CAP: usize = 16_384;
const AUDIO_TAP_RING_MASK: usize = AUDIO_TAP_RING_CAP - 1;
/// Stereo frames per UDP packet (480 frames = 10 ms @ 48 kHz -> 1,936 B datagram, well below MTU).
pub const KAUD_FRAMES_PER_PACKET: usize = 480;

/// Integer anti-aliasing decimation factor applied inside the DLL before `KAUD` UDP transmission
/// when Windows runs high-sample-rate shared mode (`192 kHz -> 48 kHz`, `96 kHz -> 48 kHz`,
/// `176.4 kHz -> 44.1 kHz`, `88.2 kHz -> 44.1 kHz`).
#[inline]
pub const fn decimation_factor_for_rate(sample_rate: u32) -> u32 {
    if sample_rate > 144_000 {
        4
    } else if sample_rate > 64_000 {
        2
    } else {
        1
    }
}

/// Output `KAUD` sample rate after DLL-side integer anti-aliasing decimation.
#[inline]
pub const fn decimated_sample_rate(sample_rate: u32) -> u32 {
    let f = decimation_factor_for_rate(sample_rate);
    sample_rate / f
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioFormatInfo {
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
    pub is_float: bool,
}

impl AudioFormatInfo {
    #[inline]
    pub const fn block_align(self) -> usize {
        (self.channels as usize) * ((self.bits_per_sample as usize) / 8)
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.sample_rate >= 8_000
            && self.sample_rate <= 192_000
            && self.channels >= 1
            && self.channels <= 16
            && matches!(self.bits_per_sample, 16 | 24 | 32)
    }
}

/// Wait-free static ring buffer storing packed stereo `i16` frames (`(L as u16) | ((R as u16) << 16)`).
pub struct LockFreeAudioTapRing {
    frames: [AtomicU32; AUDIO_TAP_RING_CAP],
    write_idx: AtomicU64,
    read_idx: AtomicU64,
    writer_busy: AtomicBool,
    sample_rate: AtomicU32,
    decim_factor: AtomicU32,
    decim_count: AtomicU32,
    decim_acc_l: AtomicI32,
    decim_acc_r: AtomicI32,
}

impl LockFreeAudioTapRing {
    pub const fn new() -> Self {
        #[allow(clippy::declare_interior_mutable_const)]
        const ZERO: AtomicU32 = AtomicU32::new(0);
        Self {
            frames: [ZERO; AUDIO_TAP_RING_CAP],
            write_idx: AtomicU64::new(0),
            read_idx: AtomicU64::new(0),
            writer_busy: AtomicBool::new(false),
            sample_rate: AtomicU32::new(48_000),
            decim_factor: AtomicU32::new(1),
            decim_count: AtomicU32::new(0),
            decim_acc_l: AtomicI32::new(0),
            decim_acc_r: AtomicI32::new(0),
        }
    }

    #[inline]
    fn pack_stereo(l: i16, r: i16) -> u32 {
        (l as u16 as u32) | ((r as u16 as u32) << 16)
    }

    #[inline]
    fn unpack_stereo(packed: u32) -> (i16, i16) {
        (
            (packed & 0xFFFF) as u16 as i16,
            ((packed >> 16) & 0xFFFF) as u16 as i16,
        )
    }

    pub fn clear(&self) {
        let w = self.write_idx.load(Ordering::Acquire);
        self.read_idx.store(w, Ordering::Release);
        if self.try_enter_writer() {
            self.decim_count.store(0, Ordering::Relaxed);
            self.decim_acc_l.store(0, Ordering::Relaxed);
            self.decim_acc_r.store(0, Ordering::Relaxed);
            self.writer_busy.store(false, Ordering::Release);
        }
    }

    pub fn available_frames(&self) -> usize {
        let w = self.write_idx.load(Ordering::Acquire);
        let r = self.read_idx.load(Ordering::Relaxed);
        w.wrapping_sub(r) as usize
    }

    pub fn sample_rate(&self) -> u32 {
        let sr = self.sample_rate.load(Ordering::Acquire);
        if (8_000..=192_000).contains(&sr) {
            sr
        } else {
            48_000
        }
    }

    #[inline]
    fn try_enter_writer(&self) -> bool {
        for _ in 0..64 {
            if self
                .writer_busy
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    /// Converts raw WASAPI PCM bytes into stereo `i16` (applying phase-continuous box-car
    /// anti-aliasing decimation whenever `fmt.sample_rate > 64_000`, e.g. `192 kHz -> 48 kHz`)
    /// and pushes them into the ring buffer without heap allocation.
    pub fn push_wasapi_pcm(
        &self,
        raw: Option<&[u8]>,
        num_frames: usize,
        fmt: AudioFormatInfo,
        is_silent: bool,
    ) -> usize {
        if num_frames == 0 || !fmt.is_valid() {
            return 0;
        }
        if !self.try_enter_writer() {
            return 0;
        }
        let factor = decimation_factor_for_rate(fmt.sample_rate);
        let out_sr = fmt.sample_rate / factor;
        self.sample_rate.store(out_sr, Ordering::Release);

        if self.decim_factor.swap(factor, Ordering::Relaxed) != factor {
            self.decim_count.store(0, Ordering::Relaxed);
            self.decim_acc_l.store(0, Ordering::Relaxed);
            self.decim_acc_r.store(0, Ordering::Relaxed);
        }

        let mut w = self.write_idx.load(Ordering::Relaxed);
        let r = self.read_idx.load(Ordering::Acquire);
        let used = w.wrapping_sub(r) as usize;
        let free = AUDIO_TAP_RING_CAP.saturating_sub(used);
        if free == 0 {
            self.writer_busy.store(false, Ordering::Release);
            return 0;
        }

        let factor_usize = factor as usize;
        if is_silent || raw.is_none() {
            let out_frames = if factor_usize == 1 {
                num_frames.min(free)
            } else {
                let prev_cnt = self.decim_count.load(Ordering::Relaxed) as usize;
                let total = prev_cnt.saturating_add(num_frames);
                let produced = (total / factor_usize).min(free);
                let rem = total % factor_usize;
                self.decim_count.store(rem as u32, Ordering::Relaxed);
                self.decim_acc_l.store(0, Ordering::Relaxed);
                self.decim_acc_r.store(0, Ordering::Relaxed);
                produced
            };
            for _ in 0..out_frames {
                self.frames[(w as usize) & AUDIO_TAP_RING_MASK].store(0, Ordering::Relaxed);
                w = w.wrapping_add(1);
            }
            self.write_idx.store(w, Ordering::Release);
            self.writer_busy.store(false, Ordering::Release);
            return out_frames;
        }

        let Some(bytes) = raw else {
            self.writer_busy.store(false, Ordering::Release);
            return 0;
        };
        let block_align = fmt.block_align();
        if block_align == 0 {
            self.writer_busy.store(false, Ordering::Release);
            return 0;
        }
        let avail_input = (bytes.len() / block_align).min(num_frames);
        let ch = fmt.channels as usize;

        if factor_usize == 1 {
            let to_write = avail_input.min(free);
            for i in 0..to_write {
                let base = i * block_align;
                let (l, r_sample) =
                    decode_frame_to_stereo_i16(&bytes[base..base + block_align], ch, fmt);
                self.frames[(w as usize) & AUDIO_TAP_RING_MASK]
                    .store(Self::pack_stereo(l, r_sample), Ordering::Relaxed);
                w = w.wrapping_add(1);
            }
            self.write_idx.store(w, Ordering::Release);
            self.writer_busy.store(false, Ordering::Release);
            return to_write;
        }

        let mut acc_l = self.decim_acc_l.load(Ordering::Relaxed);
        let mut acc_r = self.decim_acc_r.load(Ordering::Relaxed);
        let mut cnt = self.decim_count.load(Ordering::Relaxed);
        let mut written = 0usize;
        let factor_i32 = factor as i32;

        for i in 0..avail_input {
            let base = i * block_align;
            let (l, r_sample) =
                decode_frame_to_stereo_i16(&bytes[base..base + block_align], ch, fmt);
            acc_l += i32::from(l);
            acc_r += i32::from(r_sample);
            cnt += 1;
            if cnt == factor {
                if written < free {
                    let out_l =
                        (acc_l / factor_i32).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
                    let out_r =
                        (acc_r / factor_i32).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
                    self.frames[(w as usize) & AUDIO_TAP_RING_MASK]
                        .store(Self::pack_stereo(out_l, out_r), Ordering::Relaxed);
                    w = w.wrapping_add(1);
                    written += 1;
                }
                acc_l = 0;
                acc_r = 0;
                cnt = 0;
            }
        }

        self.decim_acc_l.store(acc_l, Ordering::Relaxed);
        self.decim_acc_r.store(acc_r, Ordering::Relaxed);
        self.decim_count.store(cnt, Ordering::Relaxed);
        self.write_idx.store(w, Ordering::Release);
        self.writer_busy.store(false, Ordering::Release);
        written
    }

    /// Pops up to `max_frames` stereo `i16` samples into `out_interleaved`.
    pub fn pop_stereo_i16(&self, out_interleaved: &mut Vec<i16>, max_frames: usize) -> usize {
        out_interleaved.clear();
        if max_frames == 0 {
            return 0;
        }
        let mut r = self.read_idx.load(Ordering::Relaxed);
        let w = self.write_idx.load(Ordering::Acquire);
        let avail = (w.wrapping_sub(r) as usize).min(AUDIO_TAP_RING_CAP);
        let count = avail.min(max_frames);
        if count == 0 {
            return 0;
        }
        if out_interleaved.capacity() < count * 2 {
            out_interleaved.reserve(count * 2 - out_interleaved.len());
        }
        for _ in 0..count {
            let packed = self.frames[(r as usize) & AUDIO_TAP_RING_MASK].load(Ordering::Relaxed);
            let (l, r_sample) = Self::unpack_stereo(packed);
            out_interleaved.push(l);
            out_interleaved.push(r_sample);
            r = r.wrapping_add(1);
        }
        self.read_idx.store(r, Ordering::Release);
        count
    }
}

impl Default for LockFreeAudioTapRing {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn f32_to_i16(v: f32) -> i16 {
    if !v.is_finite() {
        return 0;
    }
    let clamped = v.clamp(-1.0, 1.0);
    (clamped * 32767.0).round() as i16
}

#[inline]
fn read_sample_f32(frame: &[u8], ch_idx: usize, fmt: AudioFormatInfo) -> f32 {
    let bps = (fmt.bits_per_sample as usize) / 8;
    let off = ch_idx * bps;
    if off + bps > frame.len() {
        return 0.0;
    }
    match (fmt.is_float, fmt.bits_per_sample) {
        (true, 32) => {
            let s =
                f32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
            if s.is_finite() {
                s.clamp(-1.0, 1.0)
            } else {
                0.0
            }
        }
        (false, 16) => i16::from_le_bytes([frame[off], frame[off + 1]]) as f32 / 32768.0,
        (false, 24) => {
            let raw = (frame[off] as i32)
                | ((frame[off + 1] as i32) << 8)
                | ((frame[off + 2] as i8 as i32) << 16);
            raw as f32 / 8_388_608.0
        }
        (false, 32) => {
            let raw =
                i32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
            (raw as f64 / 2_147_483_648.0) as f32
        }
        _ => 0.0,
    }
}

#[inline]
pub fn decode_frame_to_stereo_i16(frame: &[u8], ch: usize, fmt: AudioFormatInfo) -> (i16, i16) {
    if !fmt.is_float && fmt.bits_per_sample == 16 {
        if ch == 1 && frame.len() >= 2 {
            let s = i16::from_le_bytes([frame[0], frame[1]]);
            return (s, s);
        }
        if ch == 2 && frame.len() >= 4 {
            let l = i16::from_le_bytes([frame[0], frame[1]]);
            let r = i16::from_le_bytes([frame[2], frame[3]]);
            return (l, r);
        }
    }
    if ch == 1 {
        let s = f32_to_i16(read_sample_f32(frame, 0, fmt));
        return (s, s);
    }
    if ch == 2 {
        let l = f32_to_i16(read_sample_f32(frame, 0, fmt));
        let r = f32_to_i16(read_sample_f32(frame, 1, fmt));
        return (l, r);
    }
    let fl = read_sample_f32(frame, 0, fmt);
    let fr = read_sample_f32(frame, 1, fmt);
    let fc = if ch >= 3 {
        read_sample_f32(frame, 2, fmt)
    } else {
        0.0
    };
    let sl = if ch >= 5 {
        read_sample_f32(frame, 4, fmt)
    } else {
        0.0
    };
    let sr = if ch >= 6 {
        read_sample_f32(frame, 5, fmt)
    } else {
        0.0
    };
    let l = fl + fc * core::f32::consts::FRAC_1_SQRT_2 + sl * 0.5;
    let r = fr + fc * core::f32::consts::FRAC_1_SQRT_2 + sr * 0.5;
    (f32_to_i16(l), f32_to_i16(r))
}

/// Auto-detects the true WASAPI PCM sample format (`f32`, `i16`, `i24`, or `i32`) from a
/// guaranteed-in-bounds prefix (`probe`, e.g. `<= actual_frames * 2` bytes) of a non-silent
/// `IAudioRenderClient::ReleaseBuffer` payload when `IAudioClient::Initialize` ran before DLL
/// attachment.
pub fn detect_pcm_format_from_bytes(
    probe: &[u8],
    hint: AudioFormatInfo,
) -> Option<AudioFormatInfo> {
    let aligned4 = probe.len() & !3;
    if aligned4 < 32 {
        return None;
    }

    let max_words = (aligned4 / 4).min(512);
    let mut nonzero_f32 = 0usize;
    let mut valid_f32 = 0usize;
    for idx in 0..max_words {
        let off = idx * 4;
        let bits = u32::from_le_bytes([probe[off], probe[off + 1], probe[off + 2], probe[off + 3]]);
        if bits == 0 || bits == 0x8000_0000 {
            continue;
        }
        nonzero_f32 += 1;
        let v = f32::from_bits(bits);
        if v.is_finite() {
            let av = v.abs();
            if (1e-7..=4.0).contains(&av) {
                valid_f32 += 1;
            }
        }
    }
    if nonzero_f32 < 8 {
        return None;
    }
    if valid_f32 * 100 >= nonzero_f32 * 95 {
        return Some(AudioFormatInfo {
            bits_per_sample: 32,
            is_float: true,
            ..hint
        });
    }

    let ch = (hint.channels as usize).max(1);
    let mut even_sum = 0.0f64;
    let mut even_diff_1 = 0.0f64;
    let mut even_diff_ch = 0.0f64;
    let mut odd_sum = 0.0f64;
    let mut odd_diff_1 = 0.0f64;
    let mut odd_diff_ch = 0.0f64;
    for idx in 0..max_words {
        let off = idx * 4;
        let e = i32::from(i16::from_le_bytes([probe[off], probe[off + 1]]));
        let o = i32::from(i16::from_le_bytes([probe[off + 2], probe[off + 3]]));
        even_sum += e.unsigned_abs() as f64;
        odd_sum += o.unsigned_abs() as f64;
        if idx >= 1 {
            let p_off = (idx - 1) * 4;
            let pe = i32::from(i16::from_le_bytes([probe[p_off], probe[p_off + 1]]));
            let po = i32::from(i16::from_le_bytes([probe[p_off + 2], probe[p_off + 3]]));
            even_diff_1 += (e - pe).unsigned_abs() as f64;
            odd_diff_1 += (o - po).unsigned_abs() as f64;
        }
        if idx >= ch {
            let p_off = (idx - ch) * 4;
            let pe = i32::from(i16::from_le_bytes([probe[p_off], probe[p_off + 1]]));
            let po = i32::from(i16::from_le_bytes([probe[p_off + 2], probe[p_off + 3]]));
            even_diff_ch += (e - pe).unsigned_abs() as f64;
            odd_diff_ch += (o - po).unsigned_abs() as f64;
        }
    }

    let r_even_1 = if even_sum > 1.0 {
        even_diff_1 / even_sum
    } else {
        0.0
    };
    let r_odd_1 = if odd_sum > 1.0 {
        odd_diff_1 / odd_sum
    } else {
        0.0
    };
    let r_even_ch = if even_sum > 1.0 {
        even_diff_ch / even_sum
    } else {
        0.0
    };
    let r_odd_ch = if odd_sum > 1.0 {
        odd_diff_ch / odd_sum
    } else {
        0.0
    };

    let i24_stride = ch * 3;
    let i24_frames = (probe.len() / i24_stride).min(256);
    let r_i24 = if i24_frames >= 8 {
        let mut s24 = 0.0f64;
        let mut d24 = 0.0f64;
        let mut prev0: Option<i32> = None;
        for f in 0..i24_frames {
            let off = f * i24_stride;
            let raw = (probe[off] as i32)
                | ((probe[off + 1] as i32) << 8)
                | ((probe[off + 2] as i8 as i32) << 16);
            s24 += raw.unsigned_abs() as f64;
            if let Some(p) = prev0 {
                d24 += (raw - p).unsigned_abs() as f64;
            }
            prev0 = Some(raw);
        }
        if s24 > 1.0 { d24 / s24 } else { 2.0 }
    } else {
        2.0
    };

    let i16_rough = match (even_sum > 1.0, odd_sum > 1.0) {
        (true, true) => 0.5 * (r_even_1 + r_odd_1),
        (true, false) => r_even_1,
        (false, true) => r_odd_1,
        (false, false) => 2.0,
    };

    let is_i32_dithered = even_sum > 1.0 && odd_sum > 1.0 && r_even_ch > 1.05 && r_odd_ch < 0.85;
    let is_i32_zero_padded = even_sum <= 1.0 && odd_sum > 100.0 && hint.bits_per_sample == 32;

    if is_i32_dithered || is_i32_zero_padded {
        return Some(AudioFormatInfo {
            bits_per_sample: 32,
            is_float: false,
            ..hint
        });
    }

    if r_i24 < 0.85 && r_i24 < i16_rough * 0.70 {
        return Some(AudioFormatInfo {
            bits_per_sample: 24,
            is_float: false,
            ..hint
        });
    }

    Some(AudioFormatInfo {
        bits_per_sample: 16,
        is_float: false,
        ..hint
    })
}

/// Snaps a measured WASAPI frame rate (frames/sec over `>= 400 ms`) to a standard audio rate
/// when a pre-initialized `AUTOCONVERTPCM` stream runs at a materially different rate than
/// `GetMixFormat()`.
pub fn snap_measured_sample_rate(measured_hz: u64, current_hz: u32) -> Option<u32> {
    const STANDARD_RATES: [u32; 6] = [44_100, 48_000, 88_200, 96_000, 176_400, 192_000];
    if current_hz == 0 || !(8_000..=250_000).contains(&measured_hz) {
        return None;
    }
    let best = STANDARD_RATES
        .iter()
        .copied()
        .min_by_key(|&r| measured_hz.abs_diff(u64::from(r)))?;
    if measured_hz.abs_diff(u64::from(best)) * 100 > u64::from(best) * 12 {
        return None;
    }
    if u64::from(best).abs_diff(u64::from(current_hz)) * 100 > u64::from(current_hz) * 20 {
        Some(best)
    } else {
        None
    }
}

/// Builds a `KAUD` v1 UDP datagram into a reusable byte buffer.
pub fn encode_kaud_v1_into(
    out: &mut Vec<u8>,
    sample_rate: u32,
    sequence: u32,
    local_muted: bool,
    pcm_stereo_i16: &[i16],
) {
    out.clear();
    let needed = KAUD_HEADER_LEN + pcm_stereo_i16.len() * 2;
    if out.capacity() < needed {
        out.reserve(needed - out.len());
    }
    let mut flags = KAUD_FLAG_DLL_TAP;
    if local_muted {
        flags |= KAUD_FLAG_LOCAL_MUTED;
    }
    out.extend_from_slice(&KAUD_MAGIC);
    out.push(KAUD_VERSION);
    out.push(2); // stereo
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&sequence.to_le_bytes());
    for &s in pcm_stereo_i16 {
        out.extend_from_slice(&s.to_le_bytes());
    }
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
#[cfg_attr(test, allow(dead_code, unused_imports))]
pub mod win_wasapi {
    use super::*;
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ops::Deref;
    use core::ptr::{null, null_mut};
    use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
    use minhook::MinHook;
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::sync::Mutex;
    use std::time::Duration;
    use virt_input_protocol::audio::{
        AudioTapSharedState, KAUD_DEFAULT_PORT, audio_shm_name_with_prefix,
    };

    type HRESULT = i32;
    type HANDLE = isize;
    type BOOL = i32;
    type DWORD = u32;

    const S_OK: HRESULT = 0;
    const RPC_E_CHANGED_MODE: HRESULT = 0x8001_0106_u32 as i32;
    const COINIT_MULTITHREADED: u32 = 0x0;
    const CLSCTX_ALL: u32 = 0x17;
    const E_RENDER: i32 = 0;
    const E_CONSOLE: i32 = 0;
    const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
    const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x2;
    const WAVE_FORMAT_PCM: u16 = 1;
    const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
    const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
    const FILE_MAP_ALL_ACCESS: DWORD = 0x000F_001F;
    const MEM_COMMIT: DWORD = 0x1000;
    const PAGE_NOACCESS: DWORD = 0x01;
    const PAGE_READONLY: DWORD = 0x02;
    const PAGE_READWRITE: DWORD = 0x04;
    const PAGE_WRITECOPY: DWORD = 0x08;
    const PAGE_EXECUTE_READ: DWORD = 0x20;
    const PAGE_EXECUTE_READWRITE: DWORD = 0x40;
    const PAGE_EXECUTE_WRITECOPY: DWORD = 0x80;
    const PAGE_GUARD: DWORD = 0x100;
    const PAGE_READABLE_MASK: DWORD = PAGE_READONLY
        | PAGE_READWRITE
        | PAGE_WRITECOPY
        | PAGE_EXECUTE_READ
        | PAGE_EXECUTE_READWRITE
        | PAGE_EXECUTE_WRITECOPY;
    /// Sanity cap on a single WASAPI render buffer slice (16 MiB).
    const MAX_RENDER_BUFFER_BYTES: usize = 16 * 1024 * 1024;
    /// Maximum wall-clock gap between consecutive render buffers before resetting the
    /// empirical sample-rate probe window (prevents load hitches from snapping 192 kHz to 48 kHz
    /// while leaving normal 10–50 ms WASAPI buffers untouched).
    pub(crate) const RATE_PROBE_MAX_GAP_MS: u64 = 100;

    #[repr(C)]
    #[allow(dead_code)]
    pub(crate) struct MEMORY_BASIC_INFORMATION {
        base_address: *mut c_void,
        allocation_base: *mut c_void,
        allocation_protect: DWORD,
        region_size: usize,
        state: DWORD,
        protect: DWORD,
        type_: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct GUID {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }

    const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> GUID {
        GUID { d1, d2, d3, d4 }
    }

    const CLSID_MM_DEVICE_ENUMERATOR: GUID = guid(
        0xBCDE_0395,
        0xE52F,
        0x467C,
        [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
    );
    const IID_IMM_DEVICE_ENUMERATOR: GUID = guid(
        0xA956_64D2,
        0x9614,
        0x4F35,
        [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
    );
    const IID_IAUDIO_CLIENT: GUID = guid(
        0x1CB9_AD4C,
        0xDBFA,
        0x4C32,
        [0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2],
    );
    const IID_IAUDIO_RENDER_CLIENT: GUID = guid(
        0xF294_ACFC,
        0x3146,
        0x4483,
        [0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2],
    );
    const KSDATAFORMAT_SUBTYPE_PCM: GUID = guid(
        0x0000_0001,
        0x0000,
        0x0010,
        [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
    );
    const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: GUID = guid(
        0x0000_0003,
        0x0000,
        0x0010,
        [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
    );

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct WAVEFORMATEX {
        w_format_tag: u16,
        n_channels: u16,
        n_samples_per_sec: u32,
        n_avg_bytes_per_sec: u32,
        n_block_align: u16,
        w_bits_per_sample: u16,
        cb_size: u16,
    }

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct WAVEFORMATEXTENSIBLE {
        format: WAVEFORMATEX,
        w_valid_bits_per_sample: u16,
        dw_channel_mask: u32,
        sub_format: GUID,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenFileMappingW(
            dw_desired_access: DWORD,
            b_inherit_handle: BOOL,
            lp_name: *const u16,
        ) -> HANDLE;
        fn MapViewOfFile(
            h_file_mapping_object: HANDLE,
            dw_desired_access: DWORD,
            dw_file_offset_high: DWORD,
            dw_file_offset_low: DWORD,
            dw_number_of_bytes_to_map: usize,
        ) -> *mut c_void;
        fn UnmapViewOfFile(lp_base_address: *const c_void) -> BOOL;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn GetTickCount64() -> u64;
        fn Sleep(dw_milliseconds: DWORD);
        fn VirtualQuery(
            lp_address: *const c_void,
            lp_buffer: *mut MEMORY_BASIC_INFORMATION,
            dw_length: usize,
        ) -> usize;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved: *mut c_void, co_init: u32) -> HRESULT;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const GUID,
            outer: *mut c_void,
            cls_context: u32,
            riid: *const GUID,
            ppv: *mut *mut c_void,
        ) -> HRESULT;
        fn CoTaskMemFree(pv: *mut c_void);
    }

    type FnRelease = unsafe extern "system" fn(*mut c_void) -> u32;
    type FnGetDefaultEndpoint =
        unsafe extern "system" fn(*mut c_void, i32, i32, *mut *mut c_void) -> HRESULT;
    type FnActivate = unsafe extern "system" fn(
        *mut c_void,
        *const GUID,
        u32,
        *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT;
    type FnGetMixFormat = unsafe extern "system" fn(*mut c_void, *mut *mut WAVEFORMATEX) -> HRESULT;
    type FnInitialize = unsafe extern "system" fn(
        *mut c_void,
        u32,
        u32,
        i64,
        i64,
        *const WAVEFORMATEX,
        *const GUID,
    ) -> HRESULT;
    type FnGetService =
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT;
    type FnGetBuffer = unsafe extern "system" fn(*mut c_void, u32, *mut *mut u8) -> HRESULT;
    type FnReleaseBuffer = unsafe extern "system" fn(*mut c_void, u32, u32) -> HRESULT;

    const SLOT_RELEASE: usize = 2;
    const SLOT_ENUM_GET_DEFAULT_ENDPOINT: usize = 4;
    const SLOT_DEVICE_ACTIVATE: usize = 3;
    const SLOT_CLIENT_INITIALIZE: usize = 3;
    const SLOT_CLIENT_GET_MIX_FORMAT: usize = 8;
    const SLOT_CLIENT_GET_SERVICE: usize = 14;
    const SLOT_RENDER_GET_BUFFER: usize = 3;
    const SLOT_RENDER_RELEASE_BUFFER: usize = 4;

    pub(crate) const MAX_TRACKED_CLIENTS: usize = 32;
    pub(crate) const PRIMARY_STREAM_SWITCH_MS: u64 = 300;

    #[derive(Clone, Copy)]
    pub(crate) struct ClientFormatEntry {
        pub(crate) client_ptr: usize,
        pub(crate) last_used_seq: u64,
        pub(crate) format: AudioFormatInfo,
    }

    impl ClientFormatEntry {
        pub(crate) const fn empty() -> Self {
            Self {
                client_ptr: 0,
                last_used_seq: 0,
                format: AudioFormatInfo {
                    sample_rate: 48_000,
                    channels: 2,
                    bits_per_sample: 32,
                    is_float: true,
                },
            }
        }
    }

    #[derive(Clone, Copy)]
    pub(crate) struct RenderSlot {
        pub(crate) client_ptr: usize,
        pub(crate) owner_client_ptr: usize,
        pub(crate) last_buf_ptr: usize,
        pub(crate) last_buf_frames: u32,
        pub(crate) last_used_seq: u64,
        pub(crate) format: AudioFormatInfo,
        pub(crate) format_verified: bool,
        pub(crate) exact_layout: bool,
        pub(crate) rate_verified: bool,
        pub(crate) rate_probe_start_ms: u64,
        pub(crate) rate_probe_last_ms: u64,
        pub(crate) rate_probe_frames: u64,
        pub(crate) rate_probe_buffers: u32,
    }

    impl RenderSlot {
        pub(crate) const fn empty() -> Self {
            Self {
                client_ptr: 0,
                owner_client_ptr: 0,
                last_buf_ptr: 0,
                last_buf_frames: 0,
                last_used_seq: 0,
                format: AudioFormatInfo {
                    sample_rate: 48_000,
                    channels: 2,
                    bits_per_sample: 32,
                    is_float: true,
                },
                format_verified: false,
                exact_layout: false,
                rate_verified: false,
                rate_probe_start_ms: 0,
                rate_probe_last_ms: 0,
                rate_probe_frames: 0,
                rate_probe_buffers: 0,
            }
        }
    }

    pub(crate) struct PrimaryStreamGate {
        primary_client: usize,
        last_active_ms: u64,
    }

    impl PrimaryStreamGate {
        pub(crate) const fn new() -> Self {
            Self {
                primary_client: 0,
                last_active_ms: 0,
            }
        }

        pub(crate) fn reset(&mut self) {
            self.primary_client = 0;
            self.last_active_ms = 0;
        }

        /// Binds to the first non-silent render client and only switches to another non-silent
        /// client after the primary has been silent/inactive for more than `PRIMARY_STREAM_SWITCH_MS`.
        pub(crate) fn should_capture(
            &mut self,
            client: usize,
            is_silent: bool,
            now_ms: u64,
        ) -> bool {
            if client == 0 {
                return false;
            }
            if self.primary_client == client {
                if !is_silent {
                    self.last_active_ms = now_ms;
                }
                return true;
            }
            if is_silent {
                return false;
            }
            if self.primary_client == 0
                || now_ms.saturating_sub(self.last_active_ms) > PRIMARY_STREAM_SWITCH_MS
            {
                self.primary_client = client;
                self.last_active_ms = now_ms;
                return true;
            }
            false
        }
    }

    pub(crate) struct RenderState {
        pub(crate) client_formats: [ClientFormatEntry; MAX_TRACKED_CLIENTS],
        pub(crate) slots: [RenderSlot; MAX_TRACKED_CLIENTS],
        pub(crate) seq: u64,
        pub(crate) primary: PrimaryStreamGate,
    }

    impl RenderState {
        pub(crate) const fn new() -> Self {
            Self {
                client_formats: [ClientFormatEntry::empty(); MAX_TRACKED_CLIENTS],
                slots: [RenderSlot::empty(); MAX_TRACKED_CLIENTS],
                seq: 1,
                primary: PrimaryStreamGate::new(),
            }
        }

        fn next_seq(&mut self) -> u64 {
            let s = self.seq;
            self.seq = self.seq.wrapping_add(1);
            s
        }

        pub(crate) fn record_client_format(&mut self, audio_client: usize, fmt: AudioFormatInfo) {
            if audio_client == 0 {
                return;
            }
            let cur_seq = self.next_seq();
            if let Some(entry) = self
                .client_formats
                .iter_mut()
                .find(|e| e.client_ptr == audio_client)
            {
                entry.last_used_seq = cur_seq;
                entry.format = fmt;
                return;
            }
            if let Some(entry) = self.client_formats.iter_mut().find(|e| e.client_ptr == 0) {
                entry.client_ptr = audio_client;
                entry.last_used_seq = cur_seq;
                entry.format = fmt;
                return;
            }
            if let Some((best_idx, _)) = self
                .client_formats
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used_seq)
            {
                let entry = &mut self.client_formats[best_idx];
                entry.client_ptr = audio_client;
                entry.last_used_seq = cur_seq;
                entry.format = fmt;
            }
        }

        pub(crate) fn lookup_client_format(
            &mut self,
            audio_client: usize,
        ) -> Option<AudioFormatInfo> {
            if audio_client == 0 {
                return None;
            }
            let cur_seq = self.next_seq();
            let entry = self
                .client_formats
                .iter_mut()
                .find(|e| e.client_ptr == audio_client)?;
            entry.last_used_seq = cur_seq;
            entry.format.is_valid().then_some(entry.format)
        }

        pub(crate) fn evict_client_format(&mut self, audio_client: usize) {
            if audio_client == 0 {
                return;
            }
            for entry in &mut self.client_formats {
                if entry.client_ptr == audio_client {
                    *entry = ClientFormatEntry::empty();
                }
            }
        }

        pub(crate) fn evict_com_object(&mut self, ptr: usize) {
            if ptr == 0 {
                return;
            }
            let mut related_client: usize = 0;
            for slot in &mut self.slots {
                if slot.client_ptr == ptr || slot.owner_client_ptr == ptr {
                    if slot.client_ptr == ptr && slot.owner_client_ptr != 0 {
                        related_client = slot.owner_client_ptr;
                    }
                    if self.primary.primary_client == slot.client_ptr {
                        self.primary.reset();
                    }
                    *slot = RenderSlot::empty();
                }
            }
            for entry in &mut self.client_formats {
                if entry.client_ptr == ptr
                    || (related_client != 0 && entry.client_ptr == related_client)
                {
                    *entry = ClientFormatEntry::empty();
                }
            }
        }

        pub(crate) fn reset_render_slot_format(
            &mut self,
            audio_client: usize,
            render_client: usize,
            default_fmt: AudioFormatInfo,
        ) {
            if render_client == 0 {
                return;
            }
            if let Some(slot) = self
                .slots
                .iter_mut()
                .find(|s| s.client_ptr == render_client)
            {
                slot.owner_client_ptr = audio_client;
                slot.format = default_fmt;
                slot.format_verified = false;
                slot.exact_layout = false;
                slot.rate_verified = false;
                slot.rate_probe_start_ms = 0;
                slot.rate_probe_last_ms = 0;
                slot.rate_probe_frames = 0;
                slot.rate_probe_buffers = 0;
            }
        }

        /// Finds or allocates/evicts an idle slot inside `slots` for `render_client`.
        /// Never evicts a slot with an active in-flight `last_buf_ptr != 0`.
        pub(crate) fn bind_slot_in<'a>(
            slots: &'a mut [RenderSlot],
            seq: &mut u64,
            render_client: usize,
            fmt_override: Option<AudioFormatInfo>,
            default_fmt: AudioFormatInfo,
        ) -> Option<&'a mut RenderSlot> {
            if render_client == 0 {
                return None;
            }
            let cur_seq = *seq;
            *seq = seq.wrapping_add(1);

            if let Some(idx) = slots.iter().position(|s| s.client_ptr == render_client) {
                let slot = &mut slots[idx];
                slot.last_used_seq = cur_seq;
                if let Some(fmt) = fmt_override {
                    slot.format = fmt;
                    slot.format_verified = true;
                    slot.exact_layout = true;
                    slot.rate_verified = true;
                    slot.rate_probe_start_ms = 0;
                    slot.rate_probe_last_ms = 0;
                    slot.rate_probe_frames = 0;
                    slot.rate_probe_buffers = 0;
                }
                return Some(slot);
            }

            let (fmt, verified) = match fmt_override {
                Some(f) => (f, true),
                None => (default_fmt, false),
            };
            if let Some(idx) = slots.iter().position(|s| s.client_ptr == 0) {
                let slot = &mut slots[idx];
                slot.client_ptr = render_client;
                slot.owner_client_ptr = 0;
                slot.last_buf_ptr = 0;
                slot.last_buf_frames = 0;
                slot.last_used_seq = cur_seq;
                slot.format = fmt;
                slot.format_verified = verified;
                slot.exact_layout = verified;
                slot.rate_verified = verified;
                slot.rate_probe_start_ms = 0;
                slot.rate_probe_last_ms = 0;
                slot.rate_probe_frames = 0;
                slot.rate_probe_buffers = 0;
                return Some(slot);
            }

            let best_idx = slots
                .iter()
                .enumerate()
                .filter(|(_, s)| s.last_buf_ptr == 0)
                .min_by_key(|(_, s)| s.last_used_seq)
                .map(|(i, _)| i)?;
            let slot = &mut slots[best_idx];
            slot.client_ptr = render_client;
            slot.owner_client_ptr = 0;
            slot.last_buf_ptr = 0;
            slot.last_buf_frames = 0;
            slot.last_used_seq = cur_seq;
            slot.format = fmt;
            slot.format_verified = verified;
            slot.exact_layout = verified;
            slot.rate_verified = verified;
            slot.rate_probe_start_ms = 0;
            slot.rate_probe_last_ms = 0;
            slot.rate_probe_frames = 0;
            slot.rate_probe_buffers = 0;
            Some(slot)
        }

        pub(crate) fn bind_format(
            &mut self,
            audio_client: usize,
            render_client: usize,
            fmt: AudioFormatInfo,
        ) {
            if let Some(slot) = Self::bind_slot_in(
                &mut self.slots,
                &mut self.seq,
                render_client,
                Some(fmt),
                fmt,
            ) {
                slot.owner_client_ptr = audio_client;
            }
        }

        pub(crate) fn record_get_buffer(
            &mut self,
            render_client: usize,
            buf_ptr: usize,
            frames: u32,
            default_fmt: AudioFormatInfo,
        ) {
            if render_client == 0 {
                return;
            }
            if buf_ptr == 0 || frames == 0 {
                let cur_seq = self.next_seq();
                if let Some(slot) = self
                    .slots
                    .iter_mut()
                    .find(|s| s.client_ptr == render_client)
                {
                    slot.last_buf_ptr = 0;
                    slot.last_buf_frames = 0;
                    slot.last_used_seq = cur_seq;
                }
                return;
            }
            if let Some(slot) = Self::bind_slot_in(
                &mut self.slots,
                &mut self.seq,
                render_client,
                None,
                default_fmt,
            ) {
                slot.last_buf_ptr = buf_ptr;
                slot.last_buf_frames = frames;
            }
        }

        pub(crate) fn take_release_buffer(
            &mut self,
            render_client: usize,
        ) -> Option<(usize, usize, u32, AudioFormatInfo, bool, bool)> {
            if render_client == 0 {
                return None;
            }
            let cur_seq = self.next_seq();
            let idx = self
                .slots
                .iter()
                .position(|s| s.client_ptr == render_client)?;
            let slot = &mut self.slots[idx];
            slot.last_used_seq = cur_seq;
            let buf_ptr = core::mem::replace(&mut slot.last_buf_ptr, 0);
            let max_frames = core::mem::replace(&mut slot.last_buf_frames, 0);
            (buf_ptr != 0).then_some((
                idx,
                buf_ptr,
                max_frames,
                slot.format,
                slot.format_verified,
                slot.exact_layout,
            ))
        }
    }

    static RENDER_STATE: Mutex<RenderState> = Mutex::new(RenderState::new());

    static DEFAULT_MIX_SR: AtomicU32 = AtomicU32::new(48_000);
    static DEFAULT_MIX_CH: AtomicU32 = AtomicU32::new(2);
    static DEFAULT_MIX_BITS: AtomicU32 = AtomicU32::new(32);
    static DEFAULT_MIX_FLOAT: AtomicU32 = AtomicU32::new(1);

    static AUDIO_RING: LockFreeAudioTapRing = LockFreeAudioTapRing::new();
    static AUDIO_SHM_PTR: AtomicPtr<AudioTapSharedState> = AtomicPtr::new(null_mut());
    static AUDIO_SHM_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static AUDIO_SHM_CLOSING: AtomicBool = AtomicBool::new(false);
    static AUDIO_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
    static HOOKS_INSTALLED: AtomicBool = AtomicBool::new(false);
    static SENDER_STARTED: AtomicBool = AtomicBool::new(false);

    static ORIG_CLIENT_INIT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_CLIENT_GET_SERVICE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_CLIENT_RELEASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_RENDER_RELEASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_RENDER_GET_BUFFER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static ORIG_RENDER_RELEASE_BUFFER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

    struct AudioShmGuard {
        ptr: *const AudioTapSharedState,
    }

    impl Deref for AudioShmGuard {
        type Target = AudioTapSharedState;

        fn deref(&self) -> &Self::Target {
            // SAFETY: `AUDIO_IN_FLIGHT` is incremented with `SeqCst` before reading `AUDIO_SHM_PTR`
            // and `shutdown_and_unmap` waits until `AUDIO_IN_FLIGHT == 0` after setting
            // `AUDIO_SHM_CLOSING = true` before calling `UnmapViewOfFile`.
            unsafe { &*self.ptr }
        }
    }

    impl Drop for AudioShmGuard {
        fn drop(&mut self) {
            AUDIO_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[inline]
    fn acquire_audio_shm_guard(require_enabled: bool) -> Option<AudioShmGuard> {
        if AUDIO_SHM_CLOSING.load(Ordering::SeqCst) {
            return None;
        }
        AUDIO_IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        if AUDIO_SHM_CLOSING.load(Ordering::SeqCst) {
            AUDIO_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let ptr = AUDIO_SHM_PTR.load(Ordering::Acquire);
        if ptr.is_null() {
            AUDIO_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let guard = AudioShmGuard { ptr };
        if !guard.is_valid() {
            return None;
        }
        if require_enabled && guard.enabled.load(Ordering::Acquire) != 1 {
            return None;
        }
        Some(guard)
    }

    fn default_mix_format() -> AudioFormatInfo {
        AudioFormatInfo {
            sample_rate: DEFAULT_MIX_SR.load(Ordering::Acquire),
            channels: DEFAULT_MIX_CH.load(Ordering::Acquire) as u16,
            bits_per_sample: DEFAULT_MIX_BITS.load(Ordering::Acquire) as u16,
            is_float: DEFAULT_MIX_FLOAT.load(Ordering::Acquire) != 0,
        }
    }

    /// # Safety
    /// `pwfx` must be null or point to a readable `WAVEFORMATEX` (and `WAVEFORMATEXTENSIBLE`
    /// when `wFormatTag == WAVE_FORMAT_EXTENSIBLE && cbSize >= 22`).
    unsafe fn parse_waveformat(pwfx: *const WAVEFORMATEX) -> Option<AudioFormatInfo> {
        if pwfx.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees `pwfx` points to a readable `WAVEFORMATEX`.
        let wf = unsafe { core::ptr::read_unaligned(pwfx) };
        let tag = wf.w_format_tag;
        let is_float = if tag == WAVE_FORMAT_IEEE_FLOAT {
            true
        } else if tag == WAVE_FORMAT_PCM {
            false
        } else if tag == WAVE_FORMAT_EXTENSIBLE && wf.cb_size >= 22 {
            // SAFETY: `WAVE_FORMAT_EXTENSIBLE` with `cbSize >= 22` guarantees full extensible header.
            let ext = unsafe { core::ptr::read_unaligned(pwfx as *const WAVEFORMATEXTENSIBLE) };
            let sub = ext.sub_format;
            if sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT {
                true
            } else if sub == KSDATAFORMAT_SUBTYPE_PCM {
                false
            } else {
                return None;
            }
        } else {
            return None;
        };
        let info = AudioFormatInfo {
            sample_rate: wf.n_samples_per_sec,
            channels: wf.n_channels,
            bits_per_sample: wf.w_bits_per_sample,
            is_float,
        };
        info.is_valid().then_some(info)
    }

    /// Returns the largest prefix of `[addr, addr + max_len)` verified by `VirtualQuery` to
    /// reside in committed, readable (non-guard) virtual memory. Used only for pre-initialized
    /// (`!exact_layout`) WASAPI buffers where `channels` was inferred from `DEFAULT_MIX_CH`.
    pub(crate) fn safe_readable_bytes(addr: usize, max_len: usize) -> usize {
        if addr == 0 || max_len == 0 {
            return 0;
        }
        let mut mbi = MEMORY_BASIC_INFORMATION {
            base_address: null_mut(),
            allocation_base: null_mut(),
            allocation_protect: 0,
            region_size: 0,
            state: 0,
            protect: 0,
            type_: 0,
        };
        // SAFETY: `mbi` is a valid stack `MEMORY_BASIC_INFORMATION` matching `dw_length`.
        let ret = unsafe {
            VirtualQuery(
                addr as *const c_void,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0
            || mbi.state != MEM_COMMIT
            || (mbi.protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0
            || (mbi.protect & PAGE_READABLE_MASK) == 0
        {
            return 0;
        }
        let end = (mbi.base_address as usize).saturating_add(mbi.region_size);
        end.saturating_sub(addr).min(max_len)
    }

    fn lock_render_state() -> std::sync::MutexGuard<'static, RenderState> {
        RENDER_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    unsafe extern "system" fn detour_client_initialize(
        this: *mut c_void,
        share_mode: u32,
        stream_flags: u32,
        hns_buf_dur: i64,
        hns_periodicity: i64,
        p_format: *const WAVEFORMATEX,
        audio_session_guid: *const GUID,
    ) -> HRESULT {
        let orig = ORIG_CLIENT_INIT.load(Ordering::Acquire);
        if orig.is_null() {
            return -1;
        }
        // SAFETY: `orig` is the MinHook trampoline matching `IAudioClient::Initialize`'s ABI.
        let f: FnInitialize = unsafe { core::mem::transmute(orig) };
        // SAFETY: Forwarding original COM arguments unchanged.
        let hr = unsafe {
            f(
                this,
                share_mode,
                stream_flags,
                hns_buf_dur,
                hns_periodicity,
                p_format,
                audio_session_guid,
            )
        };
        if hr >= 0 {
            // SAFETY: On successful `Initialize`, `p_format` was validated by WASAPI.
            if let Some(fmt) = unsafe { parse_waveformat(p_format) } {
                lock_render_state().record_client_format(this as usize, fmt);
            } else {
                lock_render_state().evict_client_format(this as usize);
            }
        }
        hr
    }

    unsafe extern "system" fn detour_client_get_service(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        let orig = ORIG_CLIENT_GET_SERVICE.load(Ordering::Acquire);
        if orig.is_null() {
            return -1;
        }
        // SAFETY: `orig` is the MinHook trampoline matching `IAudioClient::GetService`'s ABI.
        let f: FnGetService = unsafe { core::mem::transmute(orig) };
        // SAFETY: Forwarding original COM arguments unchanged.
        let hr = unsafe { f(this, riid, ppv) };
        if hr >= 0 && !riid.is_null() && !ppv.is_null() {
            // SAFETY: Both `riid` and `ppv` are non-null and validated by succeeded `GetService`.
            let (id, render_ptr) = unsafe { (*riid, *ppv as usize) };
            if id == IID_IAUDIO_RENDER_CLIENT {
                let def_fmt = default_mix_format();
                let mut st = lock_render_state();
                if let Some(fmt) = st.lookup_client_format(this as usize) {
                    st.bind_format(this as usize, render_ptr, fmt);
                } else {
                    st.reset_render_slot_format(this as usize, render_ptr, def_fmt);
                }
            }
        }
        hr
    }

    unsafe extern "system" fn detour_client_release(this: *mut c_void) -> u32 {
        let orig = ORIG_CLIENT_RELEASE.load(Ordering::Acquire);
        if orig.is_null() {
            return 0;
        }
        // SAFETY: `orig` is the MinHook trampoline matching `IUnknown::Release`'s ABI.
        let f: FnRelease = unsafe { core::mem::transmute(orig) };
        // SAFETY: Forwarding COM `IUnknown::Release` unchanged without holding `RENDER_STATE`.
        let rc = unsafe { f(this) };
        if rc == 0 {
            lock_render_state().evict_com_object(this as usize);
        }
        rc
    }

    unsafe extern "system" fn detour_render_release(this: *mut c_void) -> u32 {
        let orig = ORIG_RENDER_RELEASE.load(Ordering::Acquire);
        if orig.is_null() {
            return 0;
        }
        // SAFETY: `orig` is the MinHook trampoline matching `IUnknown::Release`'s ABI.
        let f: FnRelease = unsafe { core::mem::transmute(orig) };
        // SAFETY: Forwarding COM `IUnknown::Release` unchanged without holding `RENDER_STATE`.
        let rc = unsafe { f(this) };
        if rc == 0 {
            lock_render_state().evict_com_object(this as usize);
        }
        rc
    }

    unsafe extern "system" fn detour_render_get_buffer(
        this: *mut c_void,
        num_frames_requested: u32,
        pp_data: *mut *mut u8,
    ) -> HRESULT {
        let orig = ORIG_RENDER_GET_BUFFER.load(Ordering::Acquire);
        if orig.is_null() {
            return -1;
        }
        // SAFETY: `orig` is the MinHook trampoline matching `IAudioRenderClient::GetBuffer`'s ABI.
        let f: FnGetBuffer = unsafe { core::mem::transmute(orig) };
        // SAFETY: Forwarding original COM arguments unchanged.
        let hr = unsafe { f(this, num_frames_requested, pp_data) };
        // Always update or clear `last_buf_ptr` (even while audio tap is disabled) so a stale
        // freed WASAPI pointer can never survive across enable/disable toggles.
        let (data_ptr, frames) = if hr >= 0 && !pp_data.is_null() {
            // SAFETY: `pp_data` is non-null and populated by succeeded `GetBuffer`.
            (unsafe { *pp_data } as usize, num_frames_requested)
        } else {
            (0, 0)
        };
        let def_fmt = default_mix_format();
        lock_render_state().record_get_buffer(this as usize, data_ptr, frames, def_fmt);
        hr
    }

    /// Processes the tap/mute side of `IAudioRenderClient::ReleaseBuffer` and returns the
    /// outgoing `dwFlags` to forward to the real WASAPI `ReleaseBuffer`.
    ///
    /// Unconditionally clears `last_buf_ptr` for `render_client` BEFORE checking whether tapping
    /// is enabled or `num_frames_written > 0`, eliminating stale-pointer UAF across toggles or
    /// 0-frame releases.
    pub(crate) fn process_render_release_buffer(
        state: &mut RenderState,
        ring: &LockFreeAudioTapRing,
        shm: Option<&AudioTapSharedState>,
        render_client: usize,
        num_frames_written: u32,
        dw_flags: u32,
        now_ms: u64,
    ) -> u32 {
        let taken = state.take_release_buffer(render_client);
        let mut out_flags = dw_flags;
        if let Some((slot_idx, buf_ptr, max_frames, mut fmt, mut format_verified, exact_layout)) =
            taken
            && num_frames_written > 0
            && let Some(shm) = shm
            && shm.enabled.load(Ordering::Acquire) == 1
        {
            let actual_frames = num_frames_written.min(max_frames) as usize;
            if actual_frames > 0 {
                // Track empirical frame rate on pre-initialized clients to catch AUTOCONVERTPCM
                // mismatches, resetting the probe window on hitches/pauses (> 100 ms gap).
                let slot = &mut state.slots[slot_idx];
                if !slot.rate_verified {
                    if slot.rate_probe_start_ms == 0
                        || now_ms.saturating_sub(slot.rate_probe_last_ms) > RATE_PROBE_MAX_GAP_MS
                    {
                        slot.rate_probe_start_ms = now_ms;
                        slot.rate_probe_last_ms = now_ms;
                        slot.rate_probe_frames = 0;
                        slot.rate_probe_buffers = 0;
                    } else {
                        slot.rate_probe_last_ms = now_ms;
                        slot.rate_probe_frames =
                            slot.rate_probe_frames.saturating_add(actual_frames as u64);
                        slot.rate_probe_buffers = slot.rate_probe_buffers.saturating_add(1);
                        let elapsed = now_ms.saturating_sub(slot.rate_probe_start_ms);
                        if elapsed >= 400 && slot.rate_probe_buffers >= 12 {
                            let measured_hz =
                                slot.rate_probe_frames.saturating_mul(1_000) / elapsed;
                            if let Some(snapped) =
                                snap_measured_sample_rate(measured_hz, fmt.sample_rate)
                            {
                                fmt.sample_rate = snapped;
                                slot.format.sample_rate = snapped;
                            }
                            slot.rate_verified = true;
                        }
                    }
                }

                let flag_silent = (dw_flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0;
                if !format_verified && !flag_silent {
                    // Safe prefix: `actual_frames * 2` bytes is strictly in-bounds even for 1ch
                    // 16-bit PCM, additionally bounded by committed readable virtual memory.
                    let probe_len =
                        safe_readable_bytes(buf_ptr, actual_frames.saturating_mul(2).min(4096));
                    if probe_len >= 32 {
                        // SAFETY: `safe_readable_bytes` verified `[buf_ptr, buf_ptr + probe_len)`
                        // is committed, readable (non-guard) memory (<= `actual_frames * 2`).
                        let probe =
                            unsafe { core::slice::from_raw_parts(buf_ptr as *const u8, probe_len) };
                        if let Some(detected) = detect_pcm_format_from_bytes(probe, fmt) {
                            fmt = detected;
                            state.slots[slot_idx].format = detected;
                            state.slots[slot_idx].format_verified = true;
                            format_verified = true;
                        }
                    }
                }

                let mute_local = shm.mute_local_speaker.load(Ordering::Acquire) == 1;
                if !format_verified {
                    // Unverified silent buffer before first audio: push silence & flag SILENT without
                    // writing past an unverified block_align.
                    if state.primary.should_capture(render_client, true, now_ms) {
                        let pushed = ring.push_wasapi_pcm(None, actual_frames, fmt, true);
                        if pushed > 0 {
                            shm.frames_captured
                                .fetch_add(pushed as u64, Ordering::Relaxed);
                            shm.sample_rate
                                .store(decimated_sample_rate(fmt.sample_rate), Ordering::Relaxed);
                            shm.channels
                                .store(u32::from(fmt.channels), Ordering::Relaxed);
                        }
                    }
                    if mute_local {
                        out_flags |= AUDCLNT_BUFFERFLAGS_SILENT;
                        shm.silenced_buffers.fetch_add(1, Ordering::Relaxed);
                    }
                } else if fmt.is_valid()
                    && let Some(byte_len) = actual_frames.checked_mul(fmt.block_align())
                    && byte_len > 0
                    && byte_len <= MAX_RENDER_BUFFER_BYTES
                {
                    let safe_len = if !flag_silent || (mute_local && exact_layout) {
                        safe_readable_bytes(buf_ptr, byte_len)
                    } else {
                        0
                    };
                    let read_len = if flag_silent { 0 } else { safe_len };
                    let read_slice = if read_len > 0 {
                        // SAFETY: `safe_readable_bytes` verified `[buf_ptr, buf_ptr + read_len)`
                        // is committed, readable (non-guard) memory within `byte_len`, and WASAPI
                        // grants exclusive access to the buffer until original `ReleaseBuffer`.
                        Some(unsafe { core::slice::from_raw_parts(buf_ptr as *const u8, read_len) })
                    } else {
                        None
                    };
                    let is_silent =
                        flag_silent || read_slice.is_none_or(|s| s.iter().all(|&b| b == 0));
                    if state
                        .primary
                        .should_capture(render_client, is_silent, now_ms)
                    {
                        let pushed =
                            ring.push_wasapi_pcm(read_slice, actual_frames, fmt, flag_silent);
                        if pushed > 0 {
                            shm.frames_captured
                                .fetch_add(pushed as u64, Ordering::Relaxed);
                            shm.sample_rate
                                .store(decimated_sample_rate(fmt.sample_rate), Ordering::Relaxed);
                            shm.channels
                                .store(u32::from(fmt.channels), Ordering::Relaxed);
                        }
                    }
                    if mute_local {
                        // Only zero-fill when `exact_layout` is proven by `IAudioClient::Initialize`,
                        // additionally clamped to `safe_len` via `safe_readable_bytes` as
                        // defense-in-depth; for pre-initialized streams rely strictly on
                        // `AUDCLNT_BUFFERFLAGS_SILENT` so an inferred channel count can never
                        // corrupt adjacent memory.
                        if exact_layout && safe_len > 0 {
                            // SAFETY: `read_slice` is no longer live, `exact_layout` guarantees
                            // `buf_ptr` owns `byte_len` writable bytes from `GetBuffer` (clamped
                            // to committed `safe_len <= byte_len`), and WASAPI grants exclusive
                            // mutable access until original `ReleaseBuffer`.
                            unsafe {
                                core::slice::from_raw_parts_mut(buf_ptr as *mut u8, safe_len)
                                    .fill(0);
                            }
                        }
                        out_flags |= AUDCLNT_BUFFERFLAGS_SILENT;
                        shm.silenced_buffers.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        out_flags
    }

    unsafe extern "system" fn detour_render_release_buffer(
        this: *mut c_void,
        num_frames_written: u32,
        dw_flags: u32,
    ) -> HRESULT {
        let shm_guard = acquire_audio_shm_guard(true);
        // SAFETY: `GetTickCount64` has no preconditions.
        let now_ms = unsafe { GetTickCount64() };
        let out_flags = {
            let mut st = lock_render_state();
            process_render_release_buffer(
                &mut st,
                &AUDIO_RING,
                shm_guard.as_deref(),
                this as usize,
                num_frames_written,
                dw_flags,
                now_ms,
            )
        };
        drop(shm_guard);

        let orig = ORIG_RENDER_RELEASE_BUFFER.load(Ordering::Acquire);
        if orig.is_null() {
            return S_OK;
        }
        // SAFETY: `orig` is the MinHook trampoline matching `IAudioRenderClient::ReleaseBuffer`.
        let f: FnReleaseBuffer = unsafe { core::mem::transmute(orig) };
        // SAFETY: Forwarding COM arguments (with optional `SILENT` flag).
        unsafe { f(this, num_frames_written, out_flags) }
    }

    /// # Safety
    /// `obj` must point to a valid COM object whose vtable has at least `slot + 1` entries.
    unsafe fn vtable_fn(obj: *mut c_void, slot: usize) -> *mut c_void {
        // SAFETY: COM objects begin with a pointer to their vtable pointer array.
        unsafe {
            let vtbl = *(obj as *const *const *mut c_void);
            *vtbl.add(slot)
        }
    }

    /// # Safety
    /// `obj` must be null or a valid COM `IUnknown` pointer.
    unsafe fn release_com(obj: *mut c_void) {
        if !obj.is_null() {
            // SAFETY: `IUnknown::Release` is always vtable slot 2.
            let f: FnRelease = unsafe { core::mem::transmute(vtable_fn(obj, SLOT_RELEASE)) };
            // SAFETY: Releasing owned COM interface reference.
            unsafe { f(obj) };
        }
    }

    /// Ensures the separate `Local\VirtInputAudio_<pid>` mapping is opened if the host created it,
    /// installs WASAPI MinHook detours once, and spawns the sender thread.
    ///
    /// Safe to call repeatedly (e.g. on host re-attach). Returns `true` when WASAPI hooks are
    /// active.
    pub fn ensure_audio_tap_attached(
        prefix: &str,
        pid: u32,
        stop_flag: &'static AtomicBool,
    ) -> bool {
        if AUDIO_SHM_CLOSING.load(Ordering::SeqCst) {
            return false;
        }
        if AUDIO_SHM_PTR.load(Ordering::Acquire).is_null() {
            let name_w = crate::win_hook::to_wide_null(&audio_shm_name_with_prefix(prefix, pid));
            // SAFETY: `name_w` is NUL-terminated UTF-16 passed to `OpenFileMappingW`.
            let h_map = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, name_w.as_ptr()) };
            if h_map != 0 {
                // SAFETY: `h_map` is a valid mapping handle; size matches `AudioTapSharedState`.
                let view = unsafe {
                    MapViewOfFile(
                        h_map,
                        FILE_MAP_ALL_ACCESS,
                        0,
                        0,
                        size_of::<AudioTapSharedState>(),
                    )
                };
                if view.is_null() {
                    // SAFETY: Closing unused handle on map failure.
                    unsafe { CloseHandle(h_map) };
                } else {
                    AUDIO_SHM_HANDLE.store(h_map as usize, Ordering::Release);
                    AUDIO_SHM_PTR.store(view as *mut AudioTapSharedState, Ordering::Release);
                }
            }
        }

        let Some(shm) = acquire_audio_shm_guard(false) else {
            return false;
        };

        let installed = if HOOKS_INSTALLED.load(Ordering::Acquire) {
            true
        } else {
            install_wasapi_hooks()
        };

        if installed {
            shm.active.store(1, Ordering::Release);
            shm.sample_rate.store(
                decimated_sample_rate(DEFAULT_MIX_SR.load(Ordering::Acquire)),
                Ordering::Relaxed,
            );
            shm.channels
                .store(DEFAULT_MIX_CH.load(Ordering::Acquire), Ordering::Relaxed);
            spawn_sender_thread(stop_flag);
        }
        installed
    }

    fn install_wasapi_hooks() -> bool {
        if HOOKS_INSTALLED.load(Ordering::Acquire) {
            return true;
        }

        // SAFETY: Standard COM MTA initialization on worker thread.
        let hr_com = unsafe { CoInitializeEx(null_mut(), COINIT_MULTITHREADED) };
        let should_uninit = hr_com >= 0;
        if hr_com < 0 && hr_com != RPC_E_CHANGED_MODE {
            return false;
        }

        let mut enumerator: *mut c_void = null_mut();
        let mut device: *mut c_void = null_mut();
        let mut client: *mut c_void = null_mut();
        let mut render: *mut c_void = null_mut();
        let mut pwfx: *mut WAVEFORMATEX = null_mut();

        let mut init_fn: *mut c_void = null_mut();
        let mut get_svc_fn: *mut c_void = null_mut();
        let mut client_rel_fn: *mut c_void = null_mut();
        let mut render_rel_fn: *mut c_void = null_mut();
        let mut get_buf_fn: *mut c_void = null_mut();
        let mut rel_buf_fn: *mut c_void = null_mut();

        let probed = (|| -> bool {
            // SAFETY: Creating standard `MMDeviceEnumerator` COM object with valid GUID pointers.
            let hr = unsafe {
                CoCreateInstance(
                    &CLSID_MM_DEVICE_ENUMERATOR,
                    null_mut(),
                    CLSCTX_ALL,
                    &IID_IMM_DEVICE_ENUMERATOR,
                    &mut enumerator,
                )
            };
            if hr < 0 || enumerator.is_null() {
                return false;
            }
            // SAFETY: `IMMDeviceEnumerator::GetDefaultAudioEndpoint` is vtable slot 4.
            let get_def: FnGetDefaultEndpoint = unsafe {
                core::mem::transmute(vtable_fn(enumerator, SLOT_ENUM_GET_DEFAULT_ENDPOINT))
            };
            // SAFETY: Valid COM pointer and output pointer.
            if unsafe { get_def(enumerator, E_RENDER, E_CONSOLE, &mut device) } < 0
                || device.is_null()
            {
                return false;
            }
            // SAFETY: `IMMDevice::Activate` is vtable slot 3.
            let activate: FnActivate =
                unsafe { core::mem::transmute(vtable_fn(device, SLOT_DEVICE_ACTIVATE)) };
            // SAFETY: Activating `IAudioClient` on valid `IMMDevice`.
            if unsafe {
                activate(
                    device,
                    &IID_IAUDIO_CLIENT,
                    CLSCTX_ALL,
                    null_mut(),
                    &mut client,
                )
            } < 0
                || client.is_null()
            {
                return false;
            }
            // SAFETY: `IAudioClient::GetMixFormat` is vtable slot 8.
            let get_mix: FnGetMixFormat =
                unsafe { core::mem::transmute(vtable_fn(client, SLOT_CLIENT_GET_MIX_FORMAT)) };
            // SAFETY: Retrieving shared mix format allocated by COM task allocator.
            if unsafe { get_mix(client, &mut pwfx) } < 0 || pwfx.is_null() {
                return false;
            }
            // SAFETY: `pwfx` is non-null and populated by succeeded `GetMixFormat`.
            if let Some(fmt) = unsafe { parse_waveformat(pwfx) } {
                DEFAULT_MIX_SR.store(fmt.sample_rate, Ordering::Release);
                DEFAULT_MIX_CH.store(u32::from(fmt.channels), Ordering::Release);
                DEFAULT_MIX_BITS.store(u32::from(fmt.bits_per_sample), Ordering::Release);
                DEFAULT_MIX_FLOAT.store(u32::from(fmt.is_float), Ordering::Release);
            }
            // SAFETY: `IAudioClient::Initialize` is vtable slot 3.
            let init: FnInitialize =
                unsafe { core::mem::transmute(vtable_fn(client, SLOT_CLIENT_INITIALIZE)) };
            // SAFETY: Initializing temporary dummy `IAudioClient` to query `IAudioRenderClient`.
            if unsafe {
                init(
                    client,
                    AUDCLNT_SHAREMODE_SHARED,
                    0,
                    200_000,
                    0,
                    pwfx,
                    null(),
                )
            } < 0
            {
                return false;
            }
            // SAFETY: `IAudioClient::GetService` is vtable slot 14.
            let get_svc: FnGetService =
                unsafe { core::mem::transmute(vtable_fn(client, SLOT_CLIENT_GET_SERVICE)) };
            // SAFETY: Retrieving dummy `IAudioRenderClient` to inspect its vtable.
            if unsafe { get_svc(client, &IID_IAUDIO_RENDER_CLIENT, &mut render) } < 0
                || render.is_null()
            {
                return false;
            }

            // SAFETY: All COM interfaces succeeded above and remain alive until after this block.
            unsafe {
                init_fn = vtable_fn(client, SLOT_CLIENT_INITIALIZE);
                get_svc_fn = vtable_fn(client, SLOT_CLIENT_GET_SERVICE);
                client_rel_fn = vtable_fn(client, SLOT_RELEASE);
                render_rel_fn = vtable_fn(render, SLOT_RELEASE);
                get_buf_fn = vtable_fn(render, SLOT_RENDER_GET_BUFFER);
                rel_buf_fn = vtable_fn(render, SLOT_RENDER_RELEASE_BUFFER);
            }
            !get_buf_fn.is_null() && !rel_buf_fn.is_null()
        })();

        // SAFETY: Always release temporary COM objects BEFORE enabling MinHook detours.
        unsafe {
            if !pwfx.is_null() {
                CoTaskMemFree(pwfx as *mut c_void);
            }
            release_com(render);
            release_com(client);
            release_com(device);
            release_com(enumerator);
            if should_uninit {
                CoUninitialize();
            }
        }

        if !probed {
            return false;
        }

        let mut ok_render = false;
        // SAFETY: Target addresses were extracted directly from live `AudioSes.dll` COM vtables
        // and each detour signature matches its COM method ABI identically. Each trampoline is
        // stored with `Release` BEFORE enabling its specific target hook (never `enable_all_hooks`).
        unsafe {
            if !init_fn.is_null()
                && let Ok(orig) =
                    MinHook::create_hook(init_fn, detour_client_initialize as *mut c_void)
            {
                ORIG_CLIENT_INIT.store(orig, Ordering::Release);
                let _ = MinHook::enable_hook(init_fn);
            }
            if !get_svc_fn.is_null()
                && let Ok(orig) =
                    MinHook::create_hook(get_svc_fn, detour_client_get_service as *mut c_void)
            {
                ORIG_CLIENT_GET_SERVICE.store(orig, Ordering::Release);
                let _ = MinHook::enable_hook(get_svc_fn);
            }
            if !client_rel_fn.is_null()
                && let Ok(orig) =
                    MinHook::create_hook(client_rel_fn, detour_client_release as *mut c_void)
            {
                ORIG_CLIENT_RELEASE.store(orig, Ordering::Release);
                let _ = MinHook::enable_hook(client_rel_fn);
            }
            // Never double-hook if `IAudioClient` and `IAudioRenderClient` share one `Release`.
            if !render_rel_fn.is_null()
                && render_rel_fn != client_rel_fn
                && let Ok(orig) =
                    MinHook::create_hook(render_rel_fn, detour_render_release as *mut c_void)
            {
                ORIG_RENDER_RELEASE.store(orig, Ordering::Release);
                let _ = MinHook::enable_hook(render_rel_fn);
            }
            if let Ok(orig_gb) =
                MinHook::create_hook(get_buf_fn, detour_render_get_buffer as *mut c_void)
                && let Ok(orig_rb) =
                    MinHook::create_hook(rel_buf_fn, detour_render_release_buffer as *mut c_void)
            {
                ORIG_RENDER_GET_BUFFER.store(orig_gb, Ordering::Release);
                ORIG_RENDER_RELEASE_BUFFER.store(orig_rb, Ordering::Release);
                if MinHook::enable_hook(get_buf_fn).is_ok()
                    && MinHook::enable_hook(rel_buf_fn).is_ok()
                {
                    ok_render = true;
                }
            }
        }

        if ok_render {
            HOOKS_INSTALLED.store(true, Ordering::Release);
        }
        ok_render
    }

    fn spawn_sender_thread(stop_flag: &'static AtomicBool) {
        if SENDER_STARTED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _ = std::thread::Builder::new()
            .name("virt-input-kaud-tap".to_string())
            .spawn(move || {
                sender_loop(stop_flag);
                SENDER_STARTED.store(false, Ordering::Release);
            });
    }

    /// Safely drains all in-flight audio detours before unmapping the audio shared-memory view.
    pub fn shutdown_and_unmap() {
        if let Some(shm) = acquire_audio_shm_guard(false) {
            shm.active.store(0, Ordering::Release);
        }
        AUDIO_SHM_CLOSING.store(true, Ordering::SeqCst);
        let view = AUDIO_SHM_PTR.swap(null_mut(), Ordering::SeqCst);
        let h_map = AUDIO_SHM_HANDLE.swap(0, Ordering::SeqCst) as HANDLE;
        AUDIO_RING.clear();
        lock_render_state().primary.reset();

        // Wait until no audio detour holds an active `AudioShmGuard` before unmapping.
        let mut drained = false;
        for _ in 0..100 {
            if AUDIO_IN_FLIGHT.load(Ordering::SeqCst) == 0 {
                drained = true;
                break;
            }
            // SAFETY: Short yield wait during DLL shutdown.
            unsafe { Sleep(5) };
        }
        if drained {
            if !view.is_null() {
                // SAFETY: `AUDIO_SHM_PTR` is null and `AUDIO_IN_FLIGHT == 0`, so no reference exists.
                unsafe { UnmapViewOfFile(view as *const c_void) };
            }
            if h_map != 0 {
                // SAFETY: Closing owned file-mapping handle after view unmap.
                unsafe { CloseHandle(h_map) };
            }
        }
    }

    fn sender_loop(stop_flag: &'static AtomicBool) {
        let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)) else {
            return;
        };
        let _ = sock.set_nonblocking(true);

        let mut pcm_scratch: Vec<i16> = Vec::with_capacity(KAUD_FRAMES_PER_PACKET * 2);
        let mut pkt_scratch: Vec<u8> =
            Vec::with_capacity(KAUD_HEADER_LEN + KAUD_FRAMES_PER_PACKET * 4);
        let mut seq: u32 = 0;

        while !stop_flag.load(Ordering::Acquire) {
            let Some(shm) = acquire_audio_shm_guard(true) else {
                AUDIO_RING.clear();
                lock_render_state().primary.reset();
                std::thread::sleep(Duration::from_millis(25));
                continue;
            };
            let avail = AUDIO_RING.available_frames();
            if avail < KAUD_FRAMES_PER_PACKET / 2 {
                drop(shm);
                std::thread::sleep(Duration::from_millis(4));
                continue;
            }
            let port_raw = shm.kaud_port.load(Ordering::Acquire);
            let port = if (1..=65535).contains(&port_raw) {
                port_raw as u16
            } else {
                KAUD_DEFAULT_PORT
            };
            let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
            let local_muted = shm.mute_local_speaker.load(Ordering::Acquire) == 1;
            let sr = AUDIO_RING.sample_rate();

            while !stop_flag.load(Ordering::Acquire) {
                let popped = AUDIO_RING.pop_stereo_i16(&mut pcm_scratch, KAUD_FRAMES_PER_PACKET);
                if popped == 0 {
                    break;
                }
                encode_kaud_v1_into(&mut pkt_scratch, sr, seq, local_muted, &pcm_scratch);
                seq = seq.wrapping_add(1);
                if sock.send_to(&pkt_scratch, dst).is_ok() {
                    shm.packets_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    #[cfg(test)]
    mod wasapi_com_reuse_tests {
        use super::*;
        use core::mem::MaybeUninit;

        static MOCK_RELEASE_RC: AtomicU32 = AtomicU32::new(1);
        static MOCK_INIT_HR: AtomicI32 = AtomicI32::new(S_OK);
        static MOCK_GET_SVC_RENDER_PTR: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "system" fn mock_com_release(_this: *mut c_void) -> u32 {
            MOCK_RELEASE_RC.load(Ordering::Acquire)
        }

        unsafe extern "system" fn mock_client_init(
            _this: *mut c_void,
            _share_mode: u32,
            _stream_flags: u32,
            _hns_buf_dur: i64,
            _hns_periodicity: i64,
            _p_format: *const WAVEFORMATEX,
            _audio_session_guid: *const GUID,
        ) -> HRESULT {
            MOCK_INIT_HR.load(Ordering::Acquire)
        }

        unsafe extern "system" fn mock_client_get_service(
            _this: *mut c_void,
            _riid: *const GUID,
            ppv: *mut *mut c_void,
        ) -> HRESULT {
            if !ppv.is_null() {
                // SAFETY: Test passes a valid stack `*mut c_void`.
                unsafe { *ppv = MOCK_GET_SVC_RENDER_PTR.load(Ordering::Acquire) as *mut c_void };
            }
            S_OK
        }

        #[test]
        fn com_release_zero_parse_none_and_get_service_miss_evict_stale_exact_layout() {
            let fmt_8ch = AudioFormatInfo {
                sample_rate: 48_000,
                channels: 8,
                bits_per_sample: 32,
                is_float: true,
            };
            let client_a: usize = 0x7A00_0100;
            let render_a: usize = 0x7A00_0108;
            let client_r: usize = 0x7A00_0180;
            let render_r: usize = 0x7A00_0188;
            let client_b: usize = 0x7A00_0200;
            let render_b: usize = 0x7A00_0208;

            let prev_rel = ORIG_CLIENT_RELEASE.swap(
                mock_com_release as *const () as *mut c_void,
                Ordering::AcqRel,
            );
            let prev_rrel = ORIG_RENDER_RELEASE.swap(
                mock_com_release as *const () as *mut c_void,
                Ordering::AcqRel,
            );
            let prev_init = ORIG_CLIENT_INIT.swap(
                mock_client_init as *const () as *mut c_void,
                Ordering::AcqRel,
            );
            let prev_svc = ORIG_CLIENT_GET_SERVICE.swap(
                mock_client_get_service as *const () as *mut c_void,
                Ordering::AcqRel,
            );
            MOCK_INIT_HR.store(S_OK, Ordering::Release);

            // 1a. IAudioClient::Release returning rc == 1 must NOT evict; rc == 0 evicts both.
            {
                let mut st = lock_render_state();
                st.record_client_format(client_a, fmt_8ch);
                st.bind_format(client_a, render_a, fmt_8ch);
            }
            MOCK_RELEASE_RC.store(1, Ordering::Release);
            // SAFETY: Calling detour with mock trampoline installed above.
            assert_eq!(unsafe { detour_client_release(client_a as *mut c_void) }, 1);
            {
                let mut st = lock_render_state();
                assert_eq!(st.lookup_client_format(client_a), Some(fmt_8ch));
                assert!(
                    st.slots
                        .iter()
                        .any(|s| s.client_ptr == render_a && s.exact_layout)
                );
            }
            MOCK_RELEASE_RC.store(0, Ordering::Release);
            // SAFETY: Calling detour with mock trampoline returning refcount 0.
            assert_eq!(unsafe { detour_client_release(client_a as *mut c_void) }, 0);
            {
                let mut st = lock_render_state();
                assert_eq!(st.lookup_client_format(client_a), None);
                assert!(!st.slots.iter().any(|s| s.client_ptr == render_a));
            }

            // 1b. IAudioRenderClient::Release returning rc == 0 evicts both render slot & owner client.
            {
                let mut st = lock_render_state();
                st.record_client_format(client_r, fmt_8ch);
                st.bind_format(client_r, render_r, fmt_8ch);
            }
            MOCK_RELEASE_RC.store(0, Ordering::Release);
            // SAFETY: Calling detour with mock trampoline returning refcount 0.
            assert_eq!(unsafe { detour_render_release(render_r as *mut c_void) }, 0);
            {
                let mut st = lock_render_state();
                assert_eq!(st.lookup_client_format(client_r), None);
                assert!(!st.slots.iter().any(|s| s.client_ptr == render_r));
            }

            // 2. Initialize where `parse_waveformat` returns `None` erases stale `client_formats[this]`.
            {
                let mut st = lock_render_state();
                st.record_client_format(client_b, fmt_8ch);
                st.bind_format(client_b, render_b, fmt_8ch);
            }
            let unsupported_wf = WAVEFORMATEX {
                w_format_tag: 0x0055, // MPEG Layer-3 (unsupported -> parse_waveformat == None)
                n_channels: 2,
                n_samples_per_sec: 48_000,
                n_avg_bytes_per_sec: 192_000,
                n_block_align: 4,
                w_bits_per_sample: 16,
                cb_size: 0,
            };
            // SAFETY: `unsupported_wf` is a valid stack `WAVEFORMATEX`.
            assert!(unsafe { parse_waveformat(&unsupported_wf) }.is_none());
            // SAFETY: Calling `detour_client_initialize` with mock trampoline and unsupported format.
            let hr_init = unsafe {
                detour_client_initialize(
                    client_b as *mut c_void,
                    AUDCLNT_SHAREMODE_SHARED,
                    0,
                    200_000,
                    0,
                    &unsupported_wf,
                    null(),
                )
            };
            assert_eq!(hr_init, S_OK);
            assert_eq!(
                lock_render_state().lookup_client_format(client_b),
                None,
                "unsupported format Initialize must erase stale client_formats entry"
            );

            // 3. GetService miss must reset existing `slots[render_b]` (`exact_layout = false`).
            MOCK_GET_SVC_RENDER_PTR.store(render_b, Ordering::Release);
            let mut out_render: *mut c_void = null_mut();
            // SAFETY: Calling `detour_client_get_service` with mock trampoline and valid pointers.
            let hr_svc = unsafe {
                detour_client_get_service(
                    client_b as *mut c_void,
                    &IID_IAUDIO_RENDER_CLIENT,
                    &mut out_render,
                )
            };
            assert_eq!(hr_svc, S_OK);
            assert_eq!(out_render as usize, render_b);
            {
                let st = lock_render_state();
                let slot = st
                    .slots
                    .iter()
                    .find(|s| s.client_ptr == render_b)
                    .expect("render_b slot still tracked");
                assert!(
                    !slot.exact_layout,
                    "GetService miss must clear exact_layout"
                );
                assert!(!slot.format_verified);
                assert!(!slot.rate_verified);
            }

            // 4. Reused render_b after reset must NOT zero-fill past a smaller 2ch i16 buffer.
            let mut mem = MaybeUninit::<AudioTapSharedState>::zeroed();
            // SAFETY: `AudioTapSharedState` consists solely of atomics.
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(true, true, 0);
            let ring = LockFreeAudioTapRing::new();
            let mut buf = [0xAAu8; 512]; // 32 frames * 4B i16 = 128B + 384B canary
            {
                let mut st = lock_render_state();
                st.record_get_buffer(
                    render_b,
                    buf.as_mut_ptr() as usize,
                    32,
                    default_mix_format(),
                );
                let flags = process_render_release_buffer(
                    &mut st,
                    &ring,
                    Some(shm),
                    render_b,
                    32,
                    0,
                    1_000,
                );
                assert_ne!(flags & AUDCLNT_BUFFERFLAGS_SILENT, 0);
                assert!(
                    buf[128..].iter().all(|&b| b == 0xAA),
                    "reset slot must never zero-fill past real buffer"
                );
                st.evict_com_object(render_b);
            }

            ORIG_CLIENT_RELEASE.store(prev_rel, Ordering::Release);
            ORIG_RENDER_RELEASE.store(prev_rrel, Ordering::Release);
            ORIG_CLIENT_INIT.store(prev_init, Ordering::Release);
            ORIG_CLIENT_GET_SERVICE.store(prev_svc, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_converts_f32_i16_multichannel_and_encodes_kaud_v1() {
        let ring = LockFreeAudioTapRing::new();
        let fmt_f32 = AudioFormatInfo {
            sample_rate: 48_000,
            channels: 2,
            bits_per_sample: 32,
            is_float: true,
        };
        let samples = [0.5f32, -0.5, 1.0, -1.0, 0.25, -0.25, f32::NAN, 2.0];
        let mut raw = Vec::with_capacity(samples.len() * 4);
        for s in samples {
            raw.extend_from_slice(&s.to_le_bytes());
        }
        assert_eq!(ring.push_wasapi_pcm(Some(&raw), 4, fmt_f32, false), 4);
        assert_eq!(ring.available_frames(), 4);

        let mut out = Vec::new();
        assert_eq!(ring.pop_stereo_i16(&mut out, 8), 4);
        assert_eq!(out.len(), 8);
        assert!((out[0] - 16384).abs() <= 2);
        assert!((out[1] + 16384).abs() <= 2);
        assert_eq!(out[2], 32767);
        assert_eq!(out[3], -32767);
        assert_eq!(out[6], 0, "NaN converts safely to 0");
        assert_eq!(out[7], 32767, "overflow clamps safely to +32767");

        let mut pkt = Vec::new();
        encode_kaud_v1_into(&mut pkt, 48_000, 7, true, &out);
        assert_eq!(&pkt[0..4], b"KAUD");
        assert_eq!(pkt[4], 1);
        assert_eq!(pkt[5], 2);
        let flags = u16::from_le_bytes([pkt[6], pkt[7]]);
        assert_ne!(flags & KAUD_FLAG_LOCAL_MUTED, 0);
        assert_ne!(flags & KAUD_FLAG_DLL_TAP, 0);
        assert_eq!(
            u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]),
            48_000
        );
        assert_eq!(u32::from_le_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]), 7);
        assert_eq!(pkt.len(), KAUD_HEADER_LEN + out.len() * 2);

        raw.fill(0);
        assert!(raw.iter().all(|&b| b == 0));
    }

    #[test]
    fn ring_buffer_handles_mono_i16_and_5_1_downmix_and_silent_flag() {
        let ring = LockFreeAudioTapRing::new();
        let fmt_mono = AudioFormatInfo {
            sample_rate: 44_100,
            channels: 1,
            bits_per_sample: 16,
            is_float: false,
        };
        let mut mono_raw = Vec::new();
        for s in [12_000i16, -8_000i16] {
            mono_raw.extend_from_slice(&s.to_le_bytes());
        }
        assert_eq!(ring.push_wasapi_pcm(Some(&mono_raw), 2, fmt_mono, false), 2);
        let mut out = Vec::new();
        assert_eq!(ring.pop_stereo_i16(&mut out, 4), 2);
        assert_eq!(out, vec![12_000, 12_000, -8_000, -8_000]);
        assert_eq!(ring.sample_rate(), 44_100);

        let fmt_51 = AudioFormatInfo {
            sample_rate: 48_000,
            channels: 6,
            bits_per_sample: 32,
            is_float: true,
        };
        let mut raw_51 = Vec::new();
        for s in [0.2f32, 0.0, 0.4, 0.0, 0.2, 0.0] {
            raw_51.extend_from_slice(&s.to_le_bytes());
        }
        assert_eq!(ring.push_wasapi_pcm(Some(&raw_51), 1, fmt_51, false), 1);
        assert_eq!(ring.pop_stereo_i16(&mut out, 4), 1);
        assert!(out[0] > out[1] && out[1] > 5_000);

        assert_eq!(ring.push_wasapi_pcm(Some(&raw_51), 3, fmt_51, true), 3);
        assert_eq!(ring.pop_stereo_i16(&mut out, 4), 3);
        assert!(out.iter().all(|&s| s == 0));
    }

    #[cfg(windows)]
    #[test]
    fn bind_render_slot_never_clobbers_active_in_flight_buffers() {
        use win_wasapi::{RenderSlot, RenderState};

        let def_fmt = AudioFormatInfo {
            sample_rate: 48_000,
            channels: 2,
            bits_per_sample: 32,
            is_float: true,
        };
        let mut slots = [RenderSlot::empty(); 4];
        let mut seq = 1u64;

        // Fill all 4 slots and mark slots 0, 1, 3 as holding active in-flight GetBuffer pointers.
        for i in 0..4usize {
            let s = RenderState::bind_slot_in(&mut slots, &mut seq, 0x1000 + i, None, def_fmt)
                .expect("slot");
            if i != 2 {
                s.last_buf_ptr = 0xDEAD_0000 + i;
            }
        }

        // Binding a 5th client MUST evict only idle slot 2, NEVER touching slot 0/1/3!
        let evicted = RenderState::bind_slot_in(&mut slots, &mut seq, 0x2000, None, def_fmt)
            .expect("idle slot 2 evicted");
        assert_eq!(evicted.client_ptr, 0x2000);
        assert_eq!(slots[0].client_ptr, 0x1000);
        assert_eq!(slots[0].last_buf_ptr, 0xDEAD_0000);
        assert_eq!(slots[1].last_buf_ptr, 0xDEAD_0001);
        assert_eq!(slots[3].last_buf_ptr, 0xDEAD_0003);

        // Once slot 2 also has an active buffer, a 6th client must safely return None.
        slots[2].last_buf_ptr = 0xDEAD_0002;
        assert!(RenderState::bind_slot_in(&mut slots, &mut seq, 0x3000, None, def_fmt).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn release_buffer_clears_pointer_on_disabled_and_zero_frames_and_gates_primary_stream() {
        use core::mem::MaybeUninit;
        use virt_input_protocol::audio::AudioTapSharedState;
        use win_wasapi::{
            PRIMARY_STREAM_SWITCH_MS, PrimaryStreamGate, RenderState, process_render_release_buffer,
        };

        let fmt = AudioFormatInfo {
            sample_rate: 48_000,
            channels: 2,
            bits_per_sample: 16,
            is_float: false,
        };
        let mut mem = MaybeUninit::<AudioTapSharedState>::zeroed();
        // SAFETY: `AudioTapSharedState` consists solely of atomic integers where all-zero is valid.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(true, true, 0);

        let ring = LockFreeAudioTapRing::new();
        let mut st = RenderState::new();
        st.bind_format(0, 0xA001, fmt);
        st.bind_format(0, 0xB002, fmt);

        // 1. Toggling enabled=0 before ReleaseBuffer still clears last_buf_ptr and leaves buffer untouched.
        let mut buf_a = [0x11u8; 16]; // 4 frames of stereo i16
        st.record_get_buffer(0xA001, buf_a.as_mut_ptr() as usize, 4, fmt);
        shm.enabled.store(0, Ordering::Release);
        let flags_dis = process_render_release_buffer(&mut st, &ring, Some(shm), 0xA001, 4, 0, 100);
        assert_eq!(flags_dis, 0);
        assert_eq!(buf_a, [0x11u8; 16], "disabled release must not zero buffer");
        assert_eq!(ring.available_frames(), 0);
        // Re-enabling without a new GetBuffer must NOT reuse stale buf_a!
        shm.enabled.store(1, Ordering::Release);
        let _ = process_render_release_buffer(&mut st, &ring, Some(shm), 0xA001, 4, 0, 110);
        assert_eq!(buf_a, [0x11u8; 16], "stale buf_a must never be re-read");
        assert_eq!(ring.available_frames(), 0);

        // 2. Legal ReleaseBuffer(0, 0) clears last_buf_ptr so subsequent re-release cannot UAF.
        let mut buf_b = [0x22u8; 16];
        st.record_get_buffer(0xA001, buf_b.as_mut_ptr() as usize, 4, fmt);
        let _ = process_render_release_buffer(&mut st, &ring, Some(shm), 0xA001, 0, 0, 120);
        assert_eq!(buf_b, [0x22u8; 16]);
        let _ = process_render_release_buffer(&mut st, &ring, Some(shm), 0xA001, 4, 0, 130);
        assert_eq!(
            buf_b, [0x22u8; 16],
            "0-frame release must have cleared buf_b"
        );
        assert_eq!(ring.available_frames(), 0);

        // 3. Primary stream gating: stream A captures; concurrent stream B is muted but not interleaved.
        let mut buf_primary = [0x33u8; 16];
        let mut buf_secondary = [0x44u8; 16];
        st.record_get_buffer(0xA001, buf_primary.as_mut_ptr() as usize, 4, fmt);
        let f_a = process_render_release_buffer(&mut st, &ring, Some(shm), 0xA001, 4, 0, 1000);
        assert_ne!(f_a & 0x2, 0, "primary muted when mute_local_speaker == 1");
        assert!(buf_primary.iter().all(|&b| b == 0));
        assert_eq!(ring.available_frames(), 4);

        st.record_get_buffer(0xB002, buf_secondary.as_mut_ptr() as usize, 4, fmt);
        let f_b = process_render_release_buffer(&mut st, &ring, Some(shm), 0xB002, 4, 0, 1050);
        assert_ne!(f_b & 0x2, 0, "secondary still muted");
        assert!(buf_secondary.iter().all(|&b| b == 0));
        assert_eq!(
            ring.available_frames(),
            4,
            "secondary stream must not interleave frames into AUDIO_RING"
        );

        // 4. PrimaryStreamGate switches once primary has been inactive > PRIMARY_STREAM_SWITCH_MS.
        let mut gate = PrimaryStreamGate::new();
        assert!(!gate.should_capture(0xA001, true, 500));
        assert!(gate.should_capture(0xA001, false, 1000));
        assert!(!gate.should_capture(0xB002, false, 1000 + PRIMARY_STREAM_SWITCH_MS));
        assert!(gate.should_capture(0xA001, true, 1200));
        assert!(gate.should_capture(0xB002, false, 1000 + PRIMARY_STREAM_SWITCH_MS + 1));
        assert!(!gate.should_capture(0xA001, false, 1000 + PRIMARY_STREAM_SWITCH_MS + 50));
    }

    #[test]
    fn detect_pcm_format_and_192k_decimation_prevent_preinitialized_i16_crackle() {
        use core::f32::consts::TAU;

        let hint_192k_f32 = AudioFormatInfo {
            sample_rate: 192_000,
            channels: 2,
            bits_per_sample: 32,
            is_float: true,
        };
        let hint_48k_i16 = AudioFormatInfo {
            sample_rate: 48_000,
            channels: 2,
            bits_per_sample: 16,
            is_float: false,
        };

        assert_eq!(
            detect_pcm_format_from_bytes(&[0u8; 256], hint_192k_f32),
            None
        );
        assert_eq!(decimation_factor_for_rate(48_000), 1);
        assert_eq!(decimation_factor_for_rate(96_000), 2);
        assert_eq!(decimation_factor_for_rate(192_000), 4);
        assert_eq!(decimated_sample_rate(192_000), 48_000);
        assert_eq!(snap_measured_sample_rate(48_200, 192_000), Some(48_000));
        assert_eq!(snap_measured_sample_rate(189_500, 192_000), None);

        // Simulate unverified 192kHz f32 default hint receiving real 192kHz stereo i16 PCM
        let mut raw_i16 = Vec::new();
        for i in 0..512usize {
            let s = ((i as f32 / 192_000.0 * 1_000.0 * TAU).sin() * 14_000.0) as i16;
            raw_i16.extend_from_slice(&s.to_le_bytes());
            raw_i16.extend_from_slice(&(-s).to_le_bytes());
        }
        let det_i16 = detect_pcm_format_from_bytes(&raw_i16[..1024], hint_192k_f32).expect("i16");
        assert_eq!(det_i16.bits_per_sample, 16);
        assert!(!det_i16.is_float);

        // Real f32 with mismatched i16 hint
        let mut raw_f32 = Vec::new();
        for i in 0..256usize {
            let s = (i as f32 / 192_000.0 * 880.0 * TAU).sin() * 0.4;
            raw_f32.extend_from_slice(&s.to_le_bytes());
            raw_f32.extend_from_slice(&(-s).to_le_bytes());
        }
        let det_f32 = detect_pcm_format_from_bytes(&raw_f32[..1024], hint_48k_i16).expect("f32");
        assert_eq!(det_f32.bits_per_sample, 32);
        assert!(det_f32.is_float);

        // End-to-end process_render_release_buffer with guard canary past real i16 buffer!
        #[cfg(windows)]
        {
            use core::mem::MaybeUninit;
            use virt_input_protocol::audio::AudioTapSharedState;
            use win_wasapi::{RenderState, process_render_release_buffer};

            let mut mem = MaybeUninit::<AudioTapSharedState>::zeroed();
            let shm = unsafe { mem.assume_init_mut() };
            shm.init_fresh(true, true, 0);

            let ring = LockFreeAudioTapRing::new();
            let mut st = RenderState::new();
            // Allocate 512 frames of i16 (2048 bytes) + 2048-byte 0xAA canary tail that MUST stay untouched!
            let mut buf = raw_i16.clone();
            buf.extend_from_slice(&[0xAAu8; 2048]);
            st.record_get_buffer(0xC001, buf.as_mut_ptr() as usize, 512, hint_192k_f32);
            let flags =
                process_render_release_buffer(&mut st, &ring, Some(shm), 0xC001, 512, 0, 100);
            assert_ne!(
                flags & 0x2,
                0,
                "pre-initialized mute must set AUDCLNT_BUFFERFLAGS_SILENT"
            );
            assert_eq!(
                &buf[..2048],
                &raw_i16[..],
                "pre-initialized (!exact_layout) mute must NOT zero-fill unverified buffer length"
            );
            assert!(
                buf[2048..].iter().all(|&b| b == 0xAA),
                "canary past real i16 buffer must NEVER be overwritten!"
            );
            assert_eq!(ring.sample_rate(), 48_000);
            assert_eq!(ring.available_frames(), 128);
            let mut out = Vec::new();
            ring.pop_stereo_i16(&mut out, 256);
            let peak_l = out
                .iter()
                .step_by(2)
                .map(|&s| s.unsigned_abs())
                .max()
                .unwrap_or(0);
            assert!(peak_l > 12_000, "clean 1 kHz sine preserved (got {peak_l})");
        }
    }

    #[test]
    fn ring_buffer_and_detector_handle_i24_and_i32_pcm() {
        use core::f32::consts::TAU;

        // 1. 24-bit signed little-endian PCM decoding (stereo)
        let ring = LockFreeAudioTapRing::new();
        let fmt_i24 = AudioFormatInfo {
            sample_rate: 48_000,
            channels: 2,
            bits_per_sample: 24,
            is_float: false,
        };
        let encode_i24 = |v: i32| -> [u8; 3] {
            let b = v.to_le_bytes();
            [b[0], b[1], b[2]]
        };
        let mut raw_i24 = Vec::new();
        // +0.5 (+4_194_304), -0.5 (-4_194_304), near +1.0 (+8_388_607), -1.0 (-8_388_608)
        for &(l, r) in &[(4_194_304i32, -4_194_304i32), (8_388_607, -8_388_608)] {
            raw_i24.extend_from_slice(&encode_i24(l));
            raw_i24.extend_from_slice(&encode_i24(r));
        }
        assert_eq!(ring.push_wasapi_pcm(Some(&raw_i24), 2, fmt_i24, false), 2);
        let mut out = Vec::new();
        assert_eq!(ring.pop_stereo_i16(&mut out, 4), 2);
        assert!((out[0] - 16_384).abs() <= 2);
        assert!((out[1] + 16_384).abs() <= 2);
        assert_eq!(out[2], 32_767);
        assert_eq!(out[3], -32_767);

        // 2. 32-bit signed integer PCM decoding (stereo)
        let fmt_i32 = AudioFormatInfo {
            sample_rate: 48_000,
            channels: 2,
            bits_per_sample: 32,
            is_float: false,
        };
        let mut raw_i32 = Vec::new();
        for &(l, r) in &[(1_073_741_824i32, -1_073_741_824i32), (i32::MAX, i32::MIN)] {
            raw_i32.extend_from_slice(&l.to_le_bytes());
            raw_i32.extend_from_slice(&r.to_le_bytes());
        }
        assert_eq!(ring.push_wasapi_pcm(Some(&raw_i32), 2, fmt_i32, false), 2);
        assert_eq!(ring.pop_stereo_i16(&mut out, 4), 2);
        assert!((out[0] - 16_384).abs() <= 2);
        assert!((out[1] + 16_384).abs() <= 2);
        assert_eq!(out[2], 32_767);
        assert_eq!(out[3], -32_767);

        // 3. detect_pcm_format_from_bytes recognizes i24 and zero-padded/dithered i32
        let hint_f32 = AudioFormatInfo {
            sample_rate: 48_000,
            channels: 2,
            bits_per_sample: 32,
            is_float: true,
        };
        let mut sine_i24 = Vec::new();
        for i in 0..256usize {
            let s = ((i as f32 / 48_000.0 * 440.0 * TAU).sin() * 6_000_000.0) as i32;
            sine_i24.extend_from_slice(&encode_i24(s));
            sine_i24.extend_from_slice(&encode_i24(-s));
        }
        let det_i24 = detect_pcm_format_from_bytes(&sine_i24, hint_f32).expect("i24");
        assert_eq!(det_i24.bits_per_sample, 24);
        assert!(!det_i24.is_float);

        let mut sine_i32 = Vec::new();
        for i in 0..256usize {
            let s = ((i as f32 / 48_000.0 * 440.0 * TAU).sin() * 16_000.0) as i32;
            let shifted = s << 16; // zero-padded upper-16-bit i32 PCM
            sine_i32.extend_from_slice(&shifted.to_le_bytes());
            sine_i32.extend_from_slice(&(-shifted).to_le_bytes());
        }
        let det_i32 = detect_pcm_format_from_bytes(&sine_i32, hint_f32).expect("i32");
        assert_eq!(det_i32.bits_per_sample, 32);
        assert!(!det_i32.is_float);
    }

    #[cfg(windows)]
    #[test]
    fn preinitialized_surround_guard_page_and_rate_probe_hitch_reset_and_client_formats_lru() {
        use core::ffi::c_void;
        use core::mem::{MaybeUninit, size_of};
        use core::ptr::null_mut;
        use virt_input_protocol::audio::AudioTapSharedState;
        use win_wasapi::{
            MAX_TRACKED_CLIENTS, MEMORY_BASIC_INFORMATION, RenderState,
            process_render_release_buffer, safe_readable_bytes,
        };

        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<MEMORY_BASIC_INFORMATION>(), 48);
        #[cfg(target_pointer_width = "32")]
        assert_eq!(size_of::<MEMORY_BASIC_INFORMATION>(), 28);

        // 1. Pre-initialized 2ch buffer followed immediately by a PAGE_NOACCESS guard page
        //    under an 8ch surround DEFAULT_MIX_CH hint must NOT crash or write past the buffer!
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn VirtualAlloc(
                lp_address: *mut c_void,
                dw_size: usize,
                fl_allocation_type: u32,
                fl_protect: u32,
            ) -> *mut c_void;
            fn VirtualFree(lp_address: *mut c_void, dw_size: usize, dw_free_type: u32) -> i32;
            fn VirtualProtect(
                lp_address: *mut c_void,
                dw_size: usize,
                fl_new_protect: u32,
                lpfl_old_protect: *mut u32,
            ) -> i32;
        }
        const MEM_COMMIT_RESERVE: u32 = 0x3000;
        const MEM_RELEASE: u32 = 0x8000;
        const PAGE_RW: u32 = 0x04;
        const PAGE_NA: u32 = 0x01;

        // Allocate 2 pages: page 0 readable/writable, page 1 PAGE_NOACCESS.
        // SAFETY: Standard Win32 VirtualAlloc/VirtualProtect/VirtualFree test guard-page setup.
        let base = unsafe { VirtualAlloc(null_mut(), 8192, MEM_COMMIT_RESERVE, PAGE_RW) };
        assert!(!base.is_null());
        let mut old_prot: u32 = 0;
        // SAFETY: Second 4096-byte page lies inside the 8192-byte allocation.
        let ok_prot = unsafe {
            VirtualProtect(
                (base as *mut u8).add(4096).cast::<c_void>(),
                4096,
                PAGE_NA,
                &mut old_prot,
            )
        };
        assert_ne!(ok_prot, 0);

        // Place 256 frames of stereo f32 (2048 bytes) right at the end of page 0 (`base + 2048..4096`).
        // SAFETY: `base` has 4096 readable/writable bytes on page 0 (`2048 + 2048 == 4096`).
        let buf_ptr = unsafe { (base as *mut u8).add(2048) };
        // SAFETY: `buf_ptr` points to 2048 writable bytes in page 0 of `base`.
        let stereo_slice = unsafe { core::slice::from_raw_parts_mut(buf_ptr, 2048) };
        for i in 0..256usize {
            let v = ((i as f32 * 0.1).sin() * 0.5).to_le_bytes();
            stereo_slice[i * 8..i * 8 + 4].copy_from_slice(&v);
            stereo_slice[i * 8 + 4..i * 8 + 8].copy_from_slice(&v);
        }
        let orig_bytes = stereo_slice.to_vec();
        // `safe_readable_bytes` must clamp 8ch*4B*256 = 8192 bytes strictly to the 2048 readable bytes!
        assert_eq!(safe_readable_bytes(buf_ptr as usize, 8192), 2048);

        let mut mem = MaybeUninit::<AudioTapSharedState>::zeroed();
        // SAFETY: `AudioTapSharedState` consists solely of atomic integers.
        let shm = unsafe { mem.assume_init_mut() };
        shm.init_fresh(true, true, 0);
        let ring = LockFreeAudioTapRing::new();
        let mut st = RenderState::new();
        let surround_hint = AudioFormatInfo {
            sample_rate: 48_000,
            channels: 8,
            bits_per_sample: 32,
            is_float: true,
        };
        st.record_get_buffer(0xD001, buf_ptr as usize, 256, surround_hint);
        let flags = process_render_release_buffer(&mut st, &ring, Some(shm), 0xD001, 256, 0, 1000);
        assert_ne!(flags & 0x2, 0, "local speaker still muted via SILENT flag");
        assert_eq!(
            stereo_slice,
            orig_bytes.as_slice(),
            "!exact_layout must never mutate buffer memory"
        );
        // SAFETY: Freeing the 2-page test allocation.
        unsafe { VirtualFree(base, 0, MEM_RELEASE) };

        // 2. Rate-probe gap reset: a 350 ms hitch during startup must NOT snap 192 kHz -> 48 kHz!
        let mut st_rate = RenderState::new();
        let ring_rate = LockFreeAudioTapRing::new();
        let hint_192k = AudioFormatInfo {
            sample_rate: 192_000,
            channels: 2,
            bits_per_sample: 32,
            is_float: true,
        };
        let mut silent_buf = [0u8; 1920 * 8];
        // 12 buffers at 10 ms (1920 frames each @ 192 kHz)
        let mut t = 1_000u64;
        for _ in 0..12 {
            st_rate.record_get_buffer(0xE001, silent_buf.as_mut_ptr() as usize, 1920, hint_192k);
            let _ = process_render_release_buffer(
                &mut st_rate,
                &ring_rate,
                Some(shm),
                0xE001,
                1920,
                0x2, // SILENT
                t,
            );
            t += 10;
        }
        // Inject 350 ms load hitch (without gap reset, 12*1920 / 0.47s = 49,021 Hz -> snaps to 48k!)
        t += 350;
        st_rate.record_get_buffer(0xE001, silent_buf.as_mut_ptr() as usize, 1920, hint_192k);
        let _ = process_render_release_buffer(
            &mut st_rate,
            &ring_rate,
            Some(shm),
            0xE001,
            1920,
            0x2,
            t,
        );
        let slot = st_rate
            .slots
            .iter()
            .find(|s| s.client_ptr == 0xE001)
            .unwrap();
        assert_eq!(
            slot.format.sample_rate, 192_000,
            "hitch must not snap 192k to 48k"
        );
        assert!(!slot.rate_verified, "hitch must reset rate probe window");

        // Now deliver steady 50 ms buffers (9600 frames each @ 192 kHz; 50 ms <= 100 ms gap limit)
        // for 650 ms (13 buffers) -> must verify cleanly as 192 kHz without resetting!
        let mut big_buf = [0u8; 64];
        for _ in 0..13 {
            t += 50;
            st_rate.record_get_buffer(0xE001, big_buf.as_mut_ptr() as usize, 9600, hint_192k);
            let _ = process_render_release_buffer(
                &mut st_rate,
                &ring_rate,
                Some(shm),
                0xE001,
                9600,
                0x2,
                t,
            );
        }
        let slot_after = st_rate
            .slots
            .iter()
            .find(|s| s.client_ptr == 0xE001)
            .unwrap();
        assert!(
            slot_after.rate_verified,
            "steady 50 ms buffers must complete rate probe"
        );
        assert_eq!(slot_after.format.sample_rate, 192_000);

        // 3. RenderState::client_formats records, looks up, and LRU-evicts cleanly without torn reads
        let mut st_cf = RenderState::new();
        for i in 1..=(MAX_TRACKED_CLIENTS + 4) {
            let f = AudioFormatInfo {
                sample_rate: if i % 2 == 0 { 48_000 } else { 44_100 },
                channels: 2,
                bits_per_sample: 16,
                is_float: false,
            };
            st_cf.record_client_format(0x5000 + i, f);
        }
        assert!(
            st_cf.lookup_client_format(0x5001).is_none(),
            "oldest evicted"
        );
        let latest = st_cf
            .lookup_client_format(0x5000 + MAX_TRACKED_CLIENTS + 4)
            .expect("latest present");
        assert_eq!(latest.sample_rate, 48_000);
        assert_eq!(latest.bits_per_sample, 16);
    }
}
