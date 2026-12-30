//! Win32 FFI helpers for shared memory, DLL injection, window geometry, and process/service probes.

use crate::config::{DEFAULT_HOOK_DLL_NAME, DEFAULT_HOOK_DLL_X86_NAME, ProcessArch};
use crate::error::VirtInputError;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use virt_input_protocol::SharedVirtInputState;
use virt_input_protocol::audio::AudioTapSharedState;

/// Owned host-side shared-memory & wake-event mapping for [`SharedVirtInputState`].
pub(crate) struct ShmMapping {
    pub(crate) h_map: isize,
    pub(crate) h_event: isize,
    pub(crate) ptr: *mut SharedVirtInputState,
    pub(crate) already_existed: bool,
}

/// Owned host-side shared-memory mapping for optional [`AudioTapSharedState`].
pub(crate) struct AudioShmMapping {
    pub(crate) h_map: isize,
    pub(crate) ptr: *mut AudioTapSharedState,
    pub(crate) already_existed: bool,
}

/// Resolves the hook DLL path using explicit override, environment variables (`VIRT_INPUT_HOOK_DLL`,
/// `VIRT_INPUT_DLL`), executable directory, `deps/` parent, and standard `target/` paths.
pub fn resolve_dll_path(explicit: Option<&Path>) -> Result<PathBuf, VirtInputError> {
    let mut searched = Vec::new();
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        searched.push(p.to_string_lossy().into_owned());
    }
    for env_key in ["VIRT_INPUT_HOOK_DLL", "VIRT_INPUT_DLL"] {
        if let Ok(override_path) = std::env::var(env_key) {
            let trimmed = override_path.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_file() {
                    return Ok(p);
                }
                searched.push(format!("{env_key}={trimmed}"));
            }
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        // Walk up to 6 ancestor directories from the running executable so both normal binaries
        // (`target/<profile>/app.exe`), legacy Cargo test paths (`target/<profile>/deps/`), and
        // Cargo build-dir test paths (`target/<profile>/build/<pkg>/<hash>/out/`) locate the DLL.
        for dir in exe.ancestors().skip(1).take(6) {
            let candidate = dir.join(DEFAULT_HOOK_DLL_NAME);
            if candidate.is_file() {
                return Ok(candidate);
            }
            searched.push(candidate.to_string_lossy().into_owned());
        }
    }

    for profile in ["release", "debug"] {
        let p = PathBuf::from(format!("target/{profile}/{DEFAULT_HOOK_DLL_NAME}"));
        if p.is_file() {
            return Ok(p);
        }
        searched.push(p.to_string_lossy().into_owned());
    }

    Err(VirtInputError::DllNotFound { searched })
}

/// Inspects a Windows PE file header on disk to determine whether it is 32-bit (`X86`) or 64-bit (`X64`).
pub fn pe_file_arch(path: &Path) -> Option<ProcessArch> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut dos = [0u8; 64];
    f.read_exact(&mut dos).ok()?;
    if dos[0] != b'M' || dos[1] != b'Z' {
        return None;
    }
    let lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
    f.seek(SeekFrom::Start(lfanew)).ok()?;
    let mut pe = [0u8; 26];
    f.read_exact(&mut pe).ok()?;
    if &pe[0..4] != b"PE\0\0" {
        return None;
    }
    let opt_magic = u16::from_le_bytes([pe[24], pe[25]]);
    match opt_magic {
        0x010B => Some(ProcessArch::X86),
        0x020B => Some(ProcessArch::X64),
        _ => None,
    }
}

/// Resolves the 32-bit (`i686-pc-windows-msvc`) hook DLL path for WoW64 target processes.
pub fn resolve_dll_path_x86(explicit: Option<&Path>) -> Result<PathBuf, VirtInputError> {
    let mut searched = Vec::new();
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        searched.push(p.to_string_lossy().into_owned());
    }
    for env_key in ["VIRT_INPUT_HOOK_DLL_X86", "VIRT_INPUT_DLL_X86"] {
        if let Ok(override_path) = std::env::var(env_key) {
            let trimmed = override_path.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_file() {
                    return Ok(p);
                }
                searched.push(format!("{env_key}={trimmed}"));
            }
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        for dir in exe.ancestors().skip(1).take(6) {
            for rel in [
                PathBuf::from(DEFAULT_HOOK_DLL_X86_NAME),
                PathBuf::from("i686-pc-windows-msvc")
                    .join("release")
                    .join(DEFAULT_HOOK_DLL_NAME),
                PathBuf::from("i686-pc-windows-msvc")
                    .join("debug")
                    .join(DEFAULT_HOOK_DLL_NAME),
            ] {
                let candidate = dir.join(rel);
                if candidate.is_file() {
                    return Ok(candidate);
                }
                searched.push(candidate.to_string_lossy().into_owned());
            }
        }
    }

    for candidate in [
        format!("target/i686-pc-windows-msvc/release/{DEFAULT_HOOK_DLL_NAME}"),
        format!("target/i686-pc-windows-msvc/debug/{DEFAULT_HOOK_DLL_NAME}"),
        format!("target/release/{DEFAULT_HOOK_DLL_X86_NAME}"),
        format!("target/debug/{DEFAULT_HOOK_DLL_X86_NAME}"),
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Ok(p);
        }
        searched.push(p.to_string_lossy().into_owned());
    }

    Err(VirtInputError::DllNotFound { searched })
}

/// Resolves the hook DLL matching `arch`, honoring explicit overrides and auto-discovery.
pub fn resolve_dll_path_for_arch(
    arch: ProcessArch,
    explicit_x64: Option<&Path>,
    explicit_x86: Option<&Path>,
) -> Result<PathBuf, VirtInputError> {
    match arch {
        ProcessArch::X64 => resolve_dll_path(explicit_x64),
        ProcessArch::X86 => {
            if explicit_x86.is_some() {
                return resolve_dll_path_x86(explicit_x86);
            }
            // If caller passed a single `--dll` override that is already a 32-bit PE32 DLL, use it.
            if let Some(p) = explicit_x64
                && p.is_file()
                && pe_file_arch(p) == Some(ProcessArch::X86)
            {
                return Ok(p.to_path_buf());
            }
            resolve_dll_path_x86(None)
        }
    }
}

/// Parses an in-memory PE32 (`0x010B`) image's export directory using `read_at(rva, buf)` and
/// returns the RVA of `export_name`.
pub(crate) fn find_pe32_export_rva<F>(read_at: F, export_name: &str) -> Option<u32>
where
    F: Fn(usize, &mut [u8]) -> bool,
{
    let mut dos = [0u8; 64];
    if !read_at(0, &mut dos) || dos[0] != b'M' || dos[1] != b'Z' {
        return None;
    }
    let lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as usize;
    let mut pe_hdr = [0u8; 128];
    if !read_at(lfanew, &mut pe_hdr) || &pe_hdr[0..4] != b"PE\0\0" {
        return None;
    }
    let opt_magic = u16::from_le_bytes([pe_hdr[24], pe_hdr[25]]);
    if opt_magic != 0x010B {
        return None;
    }
    // DataDirectory[0] (Export Table) sits at offset 24 + 96 = 120 in PE32 optional header.
    let export_rva =
        u32::from_le_bytes([pe_hdr[120], pe_hdr[121], pe_hdr[122], pe_hdr[123]]) as usize;
    if export_rva == 0 {
        return None;
    }
    let mut exp_dir = [0u8; 40];
    if !read_at(export_rva, &mut exp_dir) {
        return None;
    }
    let num_names = u32::from_le_bytes([exp_dir[24], exp_dir[25], exp_dir[26], exp_dir[27]]);
    let addr_funcs =
        u32::from_le_bytes([exp_dir[28], exp_dir[29], exp_dir[30], exp_dir[31]]) as usize;
    let addr_names =
        u32::from_le_bytes([exp_dir[32], exp_dir[33], exp_dir[34], exp_dir[35]]) as usize;
    let addr_ords =
        u32::from_le_bytes([exp_dir[36], exp_dir[37], exp_dir[38], exp_dir[39]]) as usize;
    if num_names == 0 || num_names > 65_535 {
        return None;
    }

    let target_bytes = export_name.as_bytes();
    let mut name_buf = vec![0u8; target_bytes.len() + 1];
    let mut u32_buf = [0u8; 4];
    let mut u16_buf = [0u8; 2];

    // PE export name pointer table is lexicographically sorted; binary search keeps remote reads tiny.
    let mut lo = 0u32;
    let mut hi = num_names;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if !read_at(addr_names + (mid as usize) * 4, &mut u32_buf) {
            return None;
        }
        let name_rva = u32::from_le_bytes(u32_buf) as usize;
        let mut probe = [0u8; 64];
        if !read_at(name_rva, &mut probe) {
            return None;
        }
        let nul = probe.iter().position(|&b| b == 0).unwrap_or(probe.len());
        let candidate = &probe[..nul];
        match candidate.cmp(target_bytes) {
            core::cmp::Ordering::Equal => {
                // Confirm exact NUL termination for names longer than probe
                if target_bytes.len() < probe.len()
                    || (read_at(name_rva, &mut name_buf)
                        && &name_buf[..target_bytes.len()] == target_bytes
                        && name_buf[target_bytes.len()] == 0)
                {
                    if !read_at(addr_ords + (mid as usize) * 2, &mut u16_buf) {
                        return None;
                    }
                    let ord = u16::from_le_bytes(u16_buf) as usize;
                    if !read_at(addr_funcs + ord * 4, &mut u32_buf) {
                        return None;
                    }
                    return Some(u32::from_le_bytes(u32_buf));
                }
                return None;
            }
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
        }
    }
    None
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
mod imp {
    use super::*;
    use crate::guard::ANTICHEAT_SERVICE_NAMES;
    use core::ffi::c_void;
    use core::mem::{size_of, zeroed};
    use core::ptr::{null, null_mut};
    use virt_input_protocol::audio::audio_shm_name_with_prefix;
    use virt_input_protocol::{event_name_with_prefix, shm_name_with_prefix};

    type HANDLE = isize;
    type HWND = isize;
    type HMODULE = *mut c_void;
    type SC_HANDLE = isize;
    type BOOL = i32;
    type DWORD = u32;
    type LONG = i32;

    const INVALID_HANDLE_VALUE: HANDLE = -1;
    const ERROR_ALREADY_EXISTS: DWORD = 183;
    const PAGE_READWRITE: DWORD = 0x04;
    const FILE_MAP_ALL_ACCESS: DWORD = 0x000F_001F;
    const MEM_COMMIT: DWORD = 0x1000;
    const MEM_RESERVE: DWORD = 0x2000;
    const MEM_RELEASE: DWORD = 0x8000;
    const PROCESS_CREATE_THREAD: DWORD = 0x0002;
    const PROCESS_VM_OPERATION: DWORD = 0x0008;
    const PROCESS_VM_READ: DWORD = 0x0010;
    const PROCESS_VM_WRITE: DWORD = 0x0020;
    const PROCESS_QUERY_INFORMATION: DWORD = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
    const TH32CS_SNAPPROCESS: DWORD = 0x0000_0002;
    const TH32CS_SNAPMODULE: DWORD = 0x0000_0008;
    const TH32CS_SNAPMODULE32: DWORD = 0x0000_0010;
    const SC_MANAGER_CONNECT: DWORD = 0x0001;
    const SERVICE_QUERY_STATUS: DWORD = 0x0004;
    const SERVICE_RUNNING: DWORD = 0x0004;
    const WAIT_OBJECT_0: DWORD = 0;

    #[repr(C)]
    struct RECT {
        left: LONG,
        top: LONG,
        right: LONG,
        bottom: LONG,
    }

    #[repr(C)]
    struct POINT {
        x: LONG,
        y: LONG,
    }

    #[repr(C)]
    struct PROCESSENTRY32W {
        dw_size: DWORD,
        cnt_usage: DWORD,
        th32_process_id: DWORD,
        th32_default_heap_id: usize,
        th32_module_id: DWORD,
        cnt_threads: DWORD,
        th32_parent_process_id: DWORD,
        pc_pri_class_base: i32,
        dw_flags: DWORD,
        sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    struct MODULEENTRY32W {
        dw_size: DWORD,
        th32_module_id: DWORD,
        th32_process_id: DWORD,
        glbl_cnt_usage: DWORD,
        proc_cnt_usage: DWORD,
        mod_base_addr: *mut u8,
        mod_base_size: DWORD,
        h_module: HMODULE,
        sz_module: [u16; 256],
        sz_exe_path: [u16; 260],
    }

    #[repr(C)]
    struct SERVICE_STATUS {
        dw_service_type: DWORD,
        dw_current_state: DWORD,
        dw_controls_accepted: DWORD,
        dw_win32_exit_code: DWORD,
        dw_service_specific_exit_code: DWORD,
        dw_check_point: DWORD,
        dw_wait_hint: DWORD,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> DWORD;
        fn GetTickCount64() -> u64;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn CreateFileMappingW(
            h_file: HANDLE,
            lp_attrs: *const c_void,
            fl_protect: DWORD,
            dw_max_size_high: DWORD,
            dw_max_size_low: DWORD,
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
        fn CreateEventW(
            lp_attrs: *const c_void,
            b_manual_reset: BOOL,
            b_initial_state: BOOL,
            lp_name: *const u16,
        ) -> HANDLE;
        fn SetEvent(h_event: HANDLE) -> BOOL;
        fn OpenProcess(
            dw_desired_access: DWORD,
            b_inherit_handle: BOOL,
            dw_process_id: DWORD,
        ) -> HANDLE;
        fn QueryFullProcessImageNameW(
            h_process: HANDLE,
            dw_flags: DWORD,
            lp_exe_name: *mut u16,
            lpdw_size: *mut DWORD,
        ) -> BOOL;
        fn VirtualAllocEx(
            h_process: HANDLE,
            lp_address: *const c_void,
            dw_size: usize,
            fl_allocation_type: DWORD,
            fl_protect: DWORD,
        ) -> *mut c_void;
        fn VirtualFreeEx(
            h_process: HANDLE,
            lp_address: *mut c_void,
            dw_size: usize,
            dw_free_type: DWORD,
        ) -> BOOL;
        fn WriteProcessMemory(
            h_process: HANDLE,
            lp_base_address: *mut c_void,
            lp_buffer: *const c_void,
            n_size: usize,
            lp_number_of_bytes_written: *mut usize,
        ) -> BOOL;
        fn ReadProcessMemory(
            h_process: HANDLE,
            lp_base_address: *const c_void,
            lp_buffer: *mut c_void,
            n_size: usize,
            lp_number_of_bytes_read: *mut usize,
        ) -> BOOL;
        fn IsWow64Process(h_process: HANDLE, wow64_process: *mut BOOL) -> BOOL;
        fn GetModuleHandleW(lp_module_name: *const u16) -> HMODULE;
        fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> *const c_void;
        fn CreateRemoteThread(
            h_process: HANDLE,
            lp_thread_attributes: *const c_void,
            dw_stack_size: usize,
            lp_start_address: *const c_void,
            lp_parameter: *mut c_void,
            dw_creation_flags: DWORD,
            lp_thread_id: *mut DWORD,
        ) -> HANDLE;
        fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: DWORD) -> DWORD;
        fn CreateToolhelp32Snapshot(dw_flags: DWORD, th32_process_id: DWORD) -> HANDLE;
        fn Process32FirstW(h_snapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
        fn Process32NextW(h_snapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
        fn Module32FirstW(h_snapshot: HANDLE, lpme: *mut MODULEENTRY32W) -> BOOL;
        fn Module32NextW(h_snapshot: HANDLE, lpme: *mut MODULEENTRY32W) -> BOOL;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsWindow(hwnd: HWND) -> BOOL;
        fn GetForegroundWindow() -> HWND;
        fn GetClientRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
        fn ClientToScreen(hwnd: HWND, lp_point: *mut POINT) -> BOOL;
        fn MapVirtualKeyW(u_code: u32, u_map_type: u32) -> u32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenSCManagerW(
            lp_machine_name: *const u16,
            lp_database_name: *const u16,
            dw_desired_access: DWORD,
        ) -> SC_HANDLE;
        fn OpenServiceW(
            h_sc_manager: SC_HANDLE,
            lp_service_name: *const u16,
            dw_desired_access: DWORD,
        ) -> SC_HANDLE;
        fn QueryServiceStatus(h_service: SC_HANDLE, lp_service_status: *mut SERVICE_STATUS)
        -> BOOL;
        fn CloseServiceHandle(h_sc_object: SC_HANDLE) -> BOOL;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    fn utf16_cstr_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    pub fn get_tick_count_64() -> u64 {
        // SAFETY: `GetTickCount64` has no invariants or pointer arguments.
        unsafe { GetTickCount64() }
    }

    pub fn map_vk_to_scan(vk: u16) -> u32 {
        // SAFETY: `MapVirtualKeyW` has only scalar arguments.
        unsafe { MapVirtualKeyW(vk as u32, 0) }
    }

    pub fn set_event(h_event: isize) {
        if h_event != 0 {
            // SAFETY: Caller passes a valid Win32 event handle.
            unsafe { SetEvent(h_event) };
        }
    }

    pub fn is_window_valid(hwnd: isize) -> bool {
        // SAFETY: `IsWindow` safely validates any arbitrary `HWND` value.
        hwnd != 0 && unsafe { IsWindow(hwnd) != 0 }
    }

    pub fn foreground_window() -> isize {
        // SAFETY: `GetForegroundWindow` has no arguments.
        unsafe { GetForegroundWindow() }
    }

    pub fn client_to_screen_norm(hwnd: isize, nx: f32, ny: f32) -> Option<(i32, i32)> {
        // SAFETY: `RECT` and `POINT` are plain integer structs.
        unsafe {
            let mut rc: RECT = zeroed();
            if GetClientRect(hwnd, &mut rc) == 0 {
                return None;
            }
            let w = (rc.right - rc.left).max(1);
            let h = (rc.bottom - rc.top).max(1);
            let mut pt = POINT {
                x: (w as f32 * nx.clamp(0.0, 1.0)).round() as i32,
                y: (h as f32 * ny.clamp(0.0, 1.0)).round() as i32,
            };
            if ClientToScreen(hwnd, &mut pt) == 0 {
                return None;
            }
            Some((pt.x, pt.y))
        }
    }

    pub(crate) fn create_or_open_shm_mapping(
        prefix: &str,
        pid: u32,
    ) -> Result<ShmMapping, VirtInputError> {
        let shm_w = to_wide_null(&shm_name_with_prefix(prefix, pid));
        let evt_w = to_wide_null(&event_name_with_prefix(prefix, pid));
        let sz = size_of::<SharedVirtInputState>() as DWORD;

        // SAFETY: `shm_w` is NUL-terminated UTF-16; creating pagefile-backed mapping.
        let h_map = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE,
                0,
                sz,
                shm_w.as_ptr(),
            )
        };
        if h_map == 0 {
            // SAFETY: `GetLastError` is always safe immediately after a Win32 failure.
            let err = unsafe { GetLastError() };
            return Err(VirtInputError::ShmCreationFailed(format!(
                "CreateFileMappingW failed (err={err})"
            )));
        }
        // SAFETY: Reading `ERROR_ALREADY_EXISTS` immediately after `CreateFileMappingW`.
        let already_existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;

        // SAFETY: `h_map` is valid and `size_of::<SharedVirtInputState>()` matches creation size.
        let view = unsafe {
            MapViewOfFile(
                h_map,
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                size_of::<SharedVirtInputState>(),
            )
        };
        if view.is_null() {
            // SAFETY: Reading error and closing handle on mapping failure.
            let err = unsafe {
                let e = GetLastError();
                CloseHandle(h_map);
                e
            };
            return Err(VirtInputError::ShmCreationFailed(format!(
                "MapViewOfFile failed (err={err})"
            )));
        }

        // SAFETY: `evt_w` is NUL-terminated UTF-16; creating auto-reset wake event.
        let h_event = unsafe { CreateEventW(null(), 0, 0, evt_w.as_ptr()) };
        Ok(ShmMapping {
            h_map,
            h_event,
            ptr: view as *mut SharedVirtInputState,
            already_existed,
        })
    }

    pub(crate) fn close_shm_mapping(ptr: *mut SharedVirtInputState, h_map: isize, h_event: isize) {
        if !ptr.is_null() {
            // SAFETY: `ptr` was returned by `MapViewOfFile` and no Rust references remain.
            unsafe { UnmapViewOfFile(ptr as *const c_void) };
        }
        if h_event != 0 {
            // SAFETY: Closing owned event handle.
            unsafe { CloseHandle(h_event) };
        }
        if h_map != 0 {
            // SAFETY: Closing owned mapping handle.
            unsafe { CloseHandle(h_map) };
        }
    }

    pub(crate) fn create_or_open_audio_shm_mapping(
        prefix: &str,
        pid: u32,
    ) -> Result<AudioShmMapping, VirtInputError> {
        let shm_w = to_wide_null(&audio_shm_name_with_prefix(prefix, pid));
        let sz = size_of::<AudioTapSharedState>() as DWORD;

        // SAFETY: `shm_w` is NUL-terminated UTF-16; creating pagefile-backed audio mapping.
        let h_map = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE,
                0,
                sz,
                shm_w.as_ptr(),
            )
        };
        if h_map == 0 {
            // SAFETY: Reading Win32 error code.
            let err = unsafe { GetLastError() };
            return Err(VirtInputError::ShmCreationFailed(format!(
                "CreateFileMappingW(audio) failed (err={err})"
            )));
        }
        // SAFETY: Checking `ERROR_ALREADY_EXISTS` immediately after `CreateFileMappingW`.
        let already_existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;

        // SAFETY: `h_map` is valid and size matches `AudioTapSharedState`.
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
            // SAFETY: Reading error and closing handle on failure.
            let err = unsafe {
                let e = GetLastError();
                CloseHandle(h_map);
                e
            };
            return Err(VirtInputError::ShmCreationFailed(format!(
                "MapViewOfFile(audio) failed (err={err})"
            )));
        }

        Ok(AudioShmMapping {
            h_map,
            ptr: view as *mut AudioTapSharedState,
            already_existed,
        })
    }

    pub(crate) fn close_audio_shm_mapping(ptr: *mut AudioTapSharedState, h_map: isize) {
        if !ptr.is_null() {
            // SAFETY: `ptr` was returned by `MapViewOfFile` and no Rust references remain.
            unsafe { UnmapViewOfFile(ptr as *const c_void) };
        }
        if h_map != 0 {
            // SAFETY: Closing owned mapping handle.
            unsafe { CloseHandle(h_map) };
        }
    }

    const IMAGE_FILE_MACHINE_UNKNOWN: u16 = 0x0000;
    const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
    const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
    const ERROR_BAD_LENGTH: DWORD = 24;

    type FnIsWow64Process2 = unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> BOOL;

    /// Detects whether target `pid` is a 64-bit (`X64`) or 32-bit WoW64 (`X86`) process using
    /// `IsWow64Process2` (with automatic fallback to `IsWow64Process`).
    pub fn detect_process_arch(pid: u32) -> Result<ProcessArch, VirtInputError> {
        // SAFETY: Opening process with query-limited permission only.
        let h_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h_proc == 0 {
            // SAFETY: Reading Win32 error code immediately after `OpenProcess` failure.
            let err = unsafe { GetLastError() };
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!("OpenProcess(QUERY_LIMITED) failed (err={err})"),
            });
        }

        let k32_w = to_wide_null("kernel32.dll");
        // SAFETY: Resolving optional `IsWow64Process2` from always-loaded `kernel32.dll`.
        let p_is_wow64_2 = unsafe {
            let h_k32 = GetModuleHandleW(k32_w.as_ptr());
            GetProcAddress(h_k32, c"IsWow64Process2".as_ptr().cast())
        };

        let result = if !p_is_wow64_2.is_null() {
            // SAFETY: Function pointer matches `IsWow64Process2` ABI.
            let f: FnIsWow64Process2 = unsafe { core::mem::transmute(p_is_wow64_2) };
            let mut proc_machine: u16 = 0;
            let mut native_machine: u16 = 0;
            // SAFETY: Valid process handle and stack `u16` output pointers.
            if unsafe { f(h_proc, &mut proc_machine, &mut native_machine) } != 0 {
                match proc_machine {
                    IMAGE_FILE_MACHINE_I386 => Ok(ProcessArch::X86),
                    IMAGE_FILE_MACHINE_UNKNOWN => match native_machine {
                        IMAGE_FILE_MACHINE_AMD64 => Ok(ProcessArch::X64),
                        IMAGE_FILE_MACHINE_I386 => Ok(ProcessArch::X86),
                        other => Err(VirtInputError::UnsupportedArchitecture {
                            pid,
                            detail: format!("unsupported native machine 0x{other:04X}"),
                        }),
                    },
                    other => Err(VirtInputError::UnsupportedArchitecture {
                        pid,
                        detail: format!("unsupported WoW64 machine 0x{other:04X}"),
                    }),
                }
            } else {
                // SAFETY: Reading Win32 error code.
                let err = unsafe { GetLastError() };
                Err(VirtInputError::InjectFailed {
                    pid,
                    reason: format!("IsWow64Process2 failed (err={err})"),
                })
            }
        } else {
            let mut is_wow64: BOOL = 0;
            // SAFETY: Valid process handle and stack `BOOL` output pointer.
            if unsafe { IsWow64Process(h_proc, &mut is_wow64) } != 0 {
                if is_wow64 != 0 {
                    Ok(ProcessArch::X86)
                } else {
                    #[cfg(target_pointer_width = "64")]
                    {
                        Ok(ProcessArch::X64)
                    }
                    #[cfg(target_pointer_width = "32")]
                    {
                        Ok(ProcessArch::X86)
                    }
                }
            } else {
                // SAFETY: Reading Win32 error code.
                let err = unsafe { GetLastError() };
                Err(VirtInputError::InjectFailed {
                    pid,
                    reason: format!("IsWow64Process failed (err={err})"),
                })
            }
        };

        // SAFETY: Closing process handle.
        unsafe { CloseHandle(h_proc) };
        result
    }

    fn find_remote_wow64_kernel32_base(pid: u32) -> Result<usize, VirtInputError> {
        for attempt in 0..8 {
            // SAFETY: Snapshotting both 64-bit and 32-bit modules in `pid`.
            let snap =
                unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
            if snap == INVALID_HANDLE_VALUE || snap == 0 {
                // SAFETY: Reading Win32 error code.
                let err = unsafe { GetLastError() };
                if err == ERROR_BAD_LENGTH && attempt + 1 < 8 {
                    std::thread::sleep(std::time::Duration::from_millis(15));
                    continue;
                }
                return Err(VirtInputError::InjectFailed {
                    pid,
                    reason: format!("CreateToolhelp32Snapshot(MODULE32) failed (err={err})"),
                });
            }

            // SAFETY: `MODULEENTRY32W` is plain primitive fields.
            let mut entry: MODULEENTRY32W = unsafe { zeroed() };
            entry.dw_size = size_of::<MODULEENTRY32W>() as DWORD;
            let mut fallback_base: Option<usize> = None;
            let mut syswow64_base: Option<usize> = None;

            // SAFETY: `entry.dw_size` is initialized per Win32 contract.
            if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
                loop {
                    let mod_name = utf16_cstr_to_string(&entry.sz_module);
                    if mod_name.eq_ignore_ascii_case("kernel32.dll") {
                        let base = entry.mod_base_addr as usize;
                        if base > 0 && (base as u64) < 0x1_0000_0000u64 {
                            let exe_path = utf16_cstr_to_string(&entry.sz_exe_path);
                            if exe_path.to_ascii_lowercase().contains("syswow64") {
                                syswow64_base = Some(base);
                                break;
                            }
                            if fallback_base.is_none() {
                                fallback_base = Some(base);
                            }
                        }
                    }
                    // SAFETY: Valid snapshot handle and initialized `entry`.
                    if unsafe { Module32NextW(snap, &mut entry) } == 0 {
                        break;
                    }
                }
            }
            // SAFETY: Closing snapshot handle.
            unsafe { CloseHandle(snap) };
            if let Some(base) = syswow64_base.or(fallback_base) {
                return Ok(base);
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }

        Err(VirtInputError::InjectFailed {
            pid,
            reason: "failed to locate 32-bit SysWOW64 kernel32.dll base in WoW64 target"
                .to_string(),
        })
    }

    fn resolve_remote_wow64_load_library_w(
        pid: u32,
        h_proc: HANDLE,
    ) -> Result<*const c_void, VirtInputError> {
        let k32_base = find_remote_wow64_kernel32_base(pid)?;
        let rva = find_pe32_export_rva(
            |rva, buf| {
                let mut read = 0usize;
                // SAFETY: Reading mapped memory inside remote WoW64 `kernel32.dll` into `buf`.
                let ok = unsafe {
                    ReadProcessMemory(
                        h_proc,
                        (k32_base + rva) as *const c_void,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        &mut read,
                    )
                };
                ok != 0 && read == buf.len()
            },
            "LoadLibraryW",
        )
        .ok_or_else(|| VirtInputError::InjectFailed {
            pid,
            reason: format!(
                "failed to resolve 32-bit LoadLibraryW export from remote kernel32.dll at 0x{k32_base:X}"
            ),
        })?;
        Ok((k32_base + (rva as usize)) as *const c_void)
    }

    pub(crate) fn inject_dll_for_arch(
        pid: u32,
        target_arch: ProcessArch,
        dll_path: &Path,
    ) -> Result<(), VirtInputError> {
        if let Some(dll_arch) = pe_file_arch(dll_path)
            && dll_arch != target_arch
        {
            return Err(VirtInputError::UnsupportedArchitecture {
                pid,
                detail: format!(
                    "target is {target_arch:?} but resolved hook DLL {} is {dll_arch:?}",
                    dll_path.display()
                ),
            });
        }

        let host_arch = if cfg!(target_pointer_width = "64") {
            ProcessArch::X64
        } else {
            ProcessArch::X86
        };
        if host_arch == ProcessArch::X86 && target_arch == ProcessArch::X64 {
            return Err(VirtInputError::UnsupportedArchitecture {
                pid,
                detail: "32-bit host cannot inject into 64-bit target process".to_string(),
            });
        }

        let abs_path = std::fs::canonicalize(dll_path).unwrap_or_else(|_| dll_path.to_path_buf());
        let path_str = abs_path.to_string_lossy();
        let clean_str = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);
        let wide_path = to_wide_null(clean_str);
        let byte_len = wide_path.len() * size_of::<u16>();

        // SAFETY: Opening target process with standard remote-LoadLibrary permissions.
        let h_proc = unsafe {
            OpenProcess(
                PROCESS_CREATE_THREAD
                    | PROCESS_QUERY_INFORMATION
                    | PROCESS_VM_OPERATION
                    | PROCESS_VM_WRITE
                    | PROCESS_VM_READ,
                0,
                pid,
            )
        };
        if h_proc == 0 {
            // SAFETY: Reading Win32 error code.
            let err = unsafe { GetLastError() };
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!("OpenProcess failed (err={err})"),
            });
        }

        let load_lib: *const c_void = if target_arch == host_arch {
            let k32_w = to_wide_null("kernel32.dll");
            // SAFETY: Looking up `LoadLibraryW` export in always-loaded `kernel32.dll`.
            unsafe {
                let h_k32 = GetModuleHandleW(k32_w.as_ptr());
                GetProcAddress(h_k32, c"LoadLibraryW".as_ptr() as *const u8)
            }
        } else {
            match resolve_remote_wow64_load_library_w(pid, h_proc) {
                Ok(addr) => addr,
                Err(e) => {
                    // SAFETY: Closing process handle on failure.
                    unsafe { CloseHandle(h_proc) };
                    return Err(e);
                }
            }
        };
        if load_lib.is_null() {
            // SAFETY: Closing process handle.
            unsafe { CloseHandle(h_proc) };
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: "LoadLibraryW address resolved to null".to_string(),
            });
        }

        // SAFETY: Allocating remote buffer for NUL-terminated UTF-16 DLL path.
        let remote_mem = unsafe {
            VirtualAllocEx(
                h_proc,
                null(),
                byte_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if remote_mem.is_null() {
            // SAFETY: Reading error and closing process handle on failure.
            let err = unsafe {
                let e = GetLastError();
                CloseHandle(h_proc);
                e
            };
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!("VirtualAllocEx failed (err={err})"),
            });
        }
        if target_arch == ProcessArch::X86 && (remote_mem as usize as u64) >= 0x1_0000_0000u64 {
            // SAFETY: Cleaning up unexpected high-address allocation before failing.
            unsafe {
                VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
                CloseHandle(h_proc);
            }
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!(
                    "remote WoW64 allocation 0x{:X} exceeded 32-bit address space",
                    remote_mem as usize
                ),
            });
        }

        let mut written: usize = 0;
        // SAFETY: `wide_path` has `byte_len` readable bytes and `remote_mem` has `byte_len` writable bytes.
        let write_ok = unsafe {
            WriteProcessMemory(
                h_proc,
                remote_mem,
                wide_path.as_ptr() as *const c_void,
                byte_len,
                &mut written,
            )
        };
        if write_ok == 0 || written != byte_len {
            // SAFETY: Cleaning up remote memory and handle on write failure.
            let err = unsafe {
                let e = GetLastError();
                VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
                CloseHandle(h_proc);
                e
            };
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!("WriteProcessMemory failed (err={err})"),
            });
        }

        // SAFETY: `LoadLibraryW` takes a single `PCWSTR` parameter matching `LPTHREAD_START_ROUTINE`
        // in both native x64 and WoW64 x86 targets.
        let h_thread =
            unsafe { CreateRemoteThread(h_proc, null(), 0, load_lib, remote_mem, 0, null_mut()) };
        if h_thread == 0 {
            // SAFETY: Cleaning up remote memory and handle on thread creation failure.
            let err = unsafe {
                let e = GetLastError();
                VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
                CloseHandle(h_proc);
                e
            };
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!("CreateRemoteThread failed (err={err})"),
            });
        }

        // SAFETY: Waiting for remote `LoadLibraryW` to finish before freeing `remote_mem`.
        let wait_res = unsafe { WaitForSingleObject(h_thread, 5_000) };
        // SAFETY: Releasing handles and remote buffer (only free remote_mem if thread completed).
        unsafe {
            CloseHandle(h_thread);
            if wait_res == WAIT_OBJECT_0 {
                VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
            }
            CloseHandle(h_proc);
        }
        if wait_res != WAIT_OBJECT_0 {
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!("LoadLibraryW remote thread wait returned {wait_res}"),
            });
        }
        Ok(())
    }

    pub fn query_process_image_path(pid: u32) -> Option<PathBuf> {
        // SAFETY: Opening target with limited query right only.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h == 0 {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as DWORD;
        // SAFETY: `buf` holds `size` writable UTF-16 code units.
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size) };
        // SAFETY: Closing process handle.
        unsafe { CloseHandle(h) };
        if ok != 0 && size > 0 {
            Some(PathBuf::from(String::from_utf16_lossy(
                &buf[..size as usize],
            )))
        } else {
            None
        }
    }

    pub fn enumerate_running_process_names() -> Vec<String> {
        let mut out = Vec::new();
        // SAFETY: Standard Toolhelp32 process snapshot.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return out;
        }
        // SAFETY: `PROCESSENTRY32W` is plain primitive integers/arrays.
        let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
        entry.dw_size = size_of::<PROCESSENTRY32W>() as DWORD;
        // SAFETY: `entry.dw_size` is initialized per Win32 contract.
        if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
            loop {
                let name = utf16_cstr_to_string(&entry.sz_exe_file);
                if !name.is_empty() {
                    out.push(name);
                }
                // SAFETY: Valid snapshot handle and initialized `entry`.
                if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        // SAFETY: Closing snapshot handle.
        unsafe { CloseHandle(snap) };
        out
    }

    pub fn enumerate_process_module_names(pid: u32) -> Vec<String> {
        let mut out = Vec::new();
        if pid == 0 {
            return out;
        }
        // SAFETY: Standard Toolhelp32 module snapshot for `pid`.
        let snap =
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return out;
        }
        // SAFETY: `MODULEENTRY32W` is plain primitive fields.
        let mut entry: MODULEENTRY32W = unsafe { zeroed() };
        entry.dw_size = size_of::<MODULEENTRY32W>() as DWORD;
        // SAFETY: `entry.dw_size` is initialized per Win32 contract.
        if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
            loop {
                let name = utf16_cstr_to_string(&entry.sz_module);
                if !name.is_empty() {
                    out.push(name);
                }
                // SAFETY: Valid snapshot handle and initialized `entry`.
                if unsafe { Module32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        // SAFETY: Closing snapshot handle.
        unsafe { CloseHandle(snap) };
        out
    }

    pub fn enumerate_running_anticheat_services() -> Vec<String> {
        let mut running = Vec::new();
        // SAFETY: Connecting to local SCM with read-only `SC_MANAGER_CONNECT`.
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm == 0 {
            return running;
        }
        for &svc_name in ANTICHEAT_SERVICE_NAMES {
            let w = to_wide_null(svc_name);
            // SAFETY: `w` is NUL-terminated UTF-16; querying status only.
            let h_svc = unsafe { OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_STATUS) };
            if h_svc != 0 {
                // SAFETY: `SERVICE_STATUS` is plain integer fields.
                let mut st: SERVICE_STATUS = unsafe { zeroed() };
                // SAFETY: `h_svc` is valid and `st` is writable.
                if unsafe { QueryServiceStatus(h_svc, &mut st) } != 0
                    && st.dw_current_state == SERVICE_RUNNING
                {
                    running.push(svc_name.to_string());
                }
                // SAFETY: Closing service handle.
                unsafe { CloseServiceHandle(h_svc) };
            }
        }
        // SAFETY: Closing SCM handle.
        unsafe { CloseServiceHandle(scm) };
        running
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn get_tick_count_64() -> u64 {
        0
    }
    pub fn map_vk_to_scan(_vk: u16) -> u32 {
        0
    }
    pub fn set_event(_h_event: isize) {}
    pub fn is_window_valid(_hwnd: isize) -> bool {
        false
    }
    pub fn foreground_window() -> isize {
        0
    }
    pub fn client_to_screen_norm(_hwnd: isize, _nx: f32, _ny: f32) -> Option<(i32, i32)> {
        None
    }
    pub(crate) fn create_or_open_shm_mapping(
        _prefix: &str,
        _pid: u32,
    ) -> Result<ShmMapping, VirtInputError> {
        Err(VirtInputError::UnsupportedPlatform)
    }
    pub(crate) fn close_shm_mapping(
        _ptr: *mut SharedVirtInputState,
        _h_map: isize,
        _h_event: isize,
    ) {
    }
    pub(crate) fn create_or_open_audio_shm_mapping(
        _prefix: &str,
        _pid: u32,
    ) -> Result<AudioShmMapping, VirtInputError> {
        Err(VirtInputError::UnsupportedPlatform)
    }
    pub(crate) fn close_audio_shm_mapping(_ptr: *mut AudioTapSharedState, _h_map: isize) {}
    pub fn detect_process_arch(_pid: u32) -> Result<ProcessArch, VirtInputError> {
        Err(VirtInputError::UnsupportedPlatform)
    }
    pub(crate) fn inject_dll_for_arch(
        _pid: u32,
        _target_arch: ProcessArch,
        _dll_path: &Path,
    ) -> Result<(), VirtInputError> {
        Err(VirtInputError::UnsupportedPlatform)
    }
    pub fn query_process_image_path(_pid: u32) -> Option<PathBuf> {
        None
    }
    pub fn enumerate_running_process_names() -> Vec<String> {
        Vec::new()
    }
    pub fn enumerate_process_module_names(_pid: u32) -> Vec<String> {
        Vec::new()
    }
    pub fn enumerate_running_anticheat_services() -> Vec<String> {
        Vec::new()
    }
}

pub use imp::*;
