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

/// Strips Win32 verbatim prefixes (`\\?\UNC\server\share` -> `\\server\share`,
/// `\\?\C:\dir` -> `C:\dir`) so `LoadLibraryW` receives a standard path.
pub(crate) fn strip_win32_verbatim_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        if rest
            .as_bytes()
            .get(..4)
            .is_some_and(|b| b.eq_ignore_ascii_case(br"UNC\"))
        {
            format!(r"\\{}", &rest[4..])
        } else {
            rest.to_string()
        }
    } else {
        path.to_string()
    }
}

fn try_candidate(candidate: PathBuf, searched: &mut Vec<String>) -> Option<PathBuf> {
    if candidate.is_file() {
        return Some(candidate);
    }
    searched.push(candidate.to_string_lossy().into_owned());
    None
}

fn is_cargo_sub_dir(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("deps") || n.eq_ignore_ascii_case("examples"))
}

fn is_cargo_profile_dir(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("release") || n.eq_ignore_ascii_case("debug"))
}

/// Resolves the 64-bit hook DLL path.
///
/// If `explicit` is `Some`, it MUST exist on disk; missing explicit paths immediately return
/// `Err(VirtInputError::DllNotFound)` without falling through to environment or auto-discovery.
///
/// Release auto-discovery is restricted to explicit env vars (`VIRT_INPUT_HOOK_DLL` /
/// `VIRT_INPUT_DLL`), the running executable's directory, and `exe_dir/..` ONLY when `exe_dir`
/// is Cargo's `deps/` or `examples/` layout. CWD `target/` fallback is enabled only in debug
/// builds (`#[cfg(debug_assertions)]`).
pub fn resolve_dll_path(explicit: Option<&Path>) -> Result<PathBuf, VirtInputError> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(VirtInputError::DllNotFound {
            searched: vec![p.to_string_lossy().into_owned()],
        });
    }

    let mut searched = Vec::new();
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

    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        if let Some(found) = try_candidate(exe_dir.join(DEFAULT_HOOK_DLL_NAME), &mut searched) {
            return Ok(found);
        }
        if is_cargo_sub_dir(exe_dir)
            && let Some(parent) = exe_dir.parent()
            && let Some(found) = try_candidate(parent.join(DEFAULT_HOOK_DLL_NAME), &mut searched)
        {
            return Ok(found);
        }
    }

    #[cfg(debug_assertions)]
    {
        for profile in ["release", "debug"] {
            let p = PathBuf::from(format!("target/{profile}/{DEFAULT_HOOK_DLL_NAME}"));
            if let Some(found) = try_candidate(p, &mut searched) {
                return Ok(found);
            }
        }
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
///
/// Missing explicit paths immediately return `Err(VirtInputError::DllNotFound)`.
pub fn resolve_dll_path_x86(explicit: Option<&Path>) -> Result<PathBuf, VirtInputError> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(VirtInputError::DllNotFound {
            searched: vec![p.to_string_lossy().into_owned()],
        });
    }

    let mut searched = Vec::new();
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

    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        if let Some(found) = try_candidate(exe_dir.join(DEFAULT_HOOK_DLL_X86_NAME), &mut searched) {
            return Ok(found);
        }
        let is_sub = is_cargo_sub_dir(exe_dir);
        if is_sub
            && let Some(parent) = exe_dir.parent()
            && let Some(found) =
                try_candidate(parent.join(DEFAULT_HOOK_DLL_X86_NAME), &mut searched)
        {
            return Ok(found);
        }
        let profile_dir = if is_sub {
            exe_dir.parent()
        } else {
            Some(exe_dir)
        };
        if let Some(pdir) = profile_dir
            && is_cargo_profile_dir(pdir)
            && let Some(target_dir) = pdir.parent()
        {
            if let Some(found) = try_candidate(
                target_dir
                    .join("i686-pc-windows-msvc")
                    .join("release")
                    .join(DEFAULT_HOOK_DLL_NAME),
                &mut searched,
            ) {
                return Ok(found);
            }
            #[cfg(debug_assertions)]
            if let Some(found) = try_candidate(
                target_dir
                    .join("i686-pc-windows-msvc")
                    .join("debug")
                    .join(DEFAULT_HOOK_DLL_NAME),
                &mut searched,
            ) {
                return Ok(found);
            }
        }
    }

    #[cfg(debug_assertions)]
    {
        for candidate in [
            format!("target/i686-pc-windows-msvc/release/{DEFAULT_HOOK_DLL_NAME}"),
            format!("target/i686-pc-windows-msvc/debug/{DEFAULT_HOOK_DLL_NAME}"),
            format!("target/release/{DEFAULT_HOOK_DLL_X86_NAME}"),
            format!("target/debug/{DEFAULT_HOOK_DLL_X86_NAME}"),
        ] {
            if let Some(found) = try_candidate(PathBuf::from(candidate), &mut searched) {
                return Ok(found);
            }
        }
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
            if let Some(p) = explicit_x64 {
                if !p.is_file() {
                    return Err(VirtInputError::DllNotFound {
                        searched: vec![p.to_string_lossy().into_owned()],
                    });
                }
                if pe_file_arch(p) == Some(ProcessArch::X86) {
                    return Ok(p.to_path_buf());
                }
            }
            resolve_dll_path_x86(None)
        }
    }
}

/// Parses an in-memory PE32 (`0x010B`) image's export directory using `read_at(rva, buf)` within
/// `image_size` bounds and returns the non-forwarded RVA of `export_name`.
pub(crate) fn find_pe32_export_rva<F>(
    read_at: F,
    image_size: usize,
    export_name: &str,
) -> Option<u32>
where
    F: Fn(usize, &mut [u8]) -> bool,
{
    if image_size < 0x100 || export_name.is_empty() {
        return None;
    }
    let mut dos = [0u8; 64];
    if !read_at(0, &mut dos) || dos[0] != b'M' || dos[1] != b'Z' {
        return None;
    }
    let lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as usize;
    if lfanew.checked_add(128)? > image_size {
        return None;
    }
    let mut pe_hdr = [0u8; 128];
    if !read_at(lfanew, &mut pe_hdr) || &pe_hdr[0..4] != b"PE\0\0" {
        return None;
    }
    let opt_magic = u16::from_le_bytes([pe_hdr[24], pe_hdr[25]]);
    if opt_magic != 0x010B {
        return None;
    }
    // PE32 OptionalHeader: NumberOfRvaAndSizes sits at 24 + 92 = 116;
    // DataDirectory[0] (Export Table) sits at 24 + 96 = 120 (RVA) and 124 (Size).
    let num_rva_sizes = u32::from_le_bytes([pe_hdr[116], pe_hdr[117], pe_hdr[118], pe_hdr[119]]);
    if num_rva_sizes == 0 {
        return None;
    }
    let export_rva =
        u32::from_le_bytes([pe_hdr[120], pe_hdr[121], pe_hdr[122], pe_hdr[123]]) as usize;
    let export_size =
        u32::from_le_bytes([pe_hdr[124], pe_hdr[125], pe_hdr[126], pe_hdr[127]]) as usize;
    if export_rva == 0 || export_size < 40 {
        return None;
    }
    let export_end = export_rva.checked_add(export_size)?;
    if export_end > image_size {
        return None;
    }

    let mut exp_dir = [0u8; 40];
    if !read_at(export_rva, &mut exp_dir) {
        return None;
    }
    let num_functions =
        u32::from_le_bytes([exp_dir[20], exp_dir[21], exp_dir[22], exp_dir[23]]) as usize;
    let num_names =
        u32::from_le_bytes([exp_dir[24], exp_dir[25], exp_dir[26], exp_dir[27]]) as usize;
    let addr_funcs =
        u32::from_le_bytes([exp_dir[28], exp_dir[29], exp_dir[30], exp_dir[31]]) as usize;
    let addr_names =
        u32::from_le_bytes([exp_dir[32], exp_dir[33], exp_dir[34], exp_dir[35]]) as usize;
    let addr_ords =
        u32::from_le_bytes([exp_dir[36], exp_dir[37], exp_dir[38], exp_dir[39]]) as usize;

    if num_functions == 0 || num_names == 0 || num_names > 65_535 {
        return None;
    }
    if addr_funcs.checked_add(num_functions.checked_mul(4)?)? > image_size
        || addr_names.checked_add(num_names.checked_mul(4)?)? > image_size
        || addr_ords.checked_add(num_names.checked_mul(2)?)? > image_size
    {
        return None;
    }

    let target_bytes = export_name.as_bytes();
    let full_name_len = target_bytes.len().checked_add(1)?;
    let mut name_buf = vec![0u8; full_name_len];
    let mut u32_buf = [0u8; 4];
    let mut u16_buf = [0u8; 2];

    // PE export name pointer table is lexicographically sorted; binary search keeps remote reads tiny.
    let mut lo = 0usize;
    let mut hi = num_names;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let name_ptr_rva = addr_names.checked_add(mid.checked_mul(4)?)?;
        if !read_at(name_ptr_rva, &mut u32_buf) {
            return None;
        }
        let name_rva = u32::from_le_bytes(u32_buf) as usize;
        if name_rva >= image_size {
            return None;
        }
        // Clamp probe length to image boundary so names near page/image ends never fail partial-copy.
        let probe_len = (image_size - name_rva).min(64);
        let mut probe = [0u8; 64];
        if !read_at(name_rva, &mut probe[..probe_len]) {
            return None;
        }
        let nul_pos = probe[..probe_len].iter().position(|&b| b == 0);
        let candidate = &probe[..nul_pos.unwrap_or(probe_len)];
        let ordering = if nul_pos.is_none()
            && probe_len == 64
            && target_bytes.len() >= 64
            && candidate == &target_bytes[..64]
        {
            // Name is >= 64 bytes and shares the 64-byte prefix; read full target length + NUL.
            if name_rva.checked_add(full_name_len)? > image_size
                || !read_at(name_rva, &mut name_buf)
            {
                return None;
            }
            let full_nul = name_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(full_name_len);
            name_buf[..full_nul].cmp(target_bytes)
        } else {
            candidate.cmp(target_bytes)
        };

        match ordering {
            core::cmp::Ordering::Equal => {
                // Confirm NUL termination within image bounds.
                let terminated = if target_bytes.len() < probe_len {
                    nul_pos == Some(target_bytes.len())
                } else {
                    name_rva.checked_add(full_name_len)? <= image_size
                        && read_at(name_rva, &mut name_buf)
                        && &name_buf[..target_bytes.len()] == target_bytes
                        && name_buf[target_bytes.len()] == 0
                };
                if !terminated {
                    return None;
                }
                let ord_rva = addr_ords.checked_add(mid.checked_mul(2)?)?;
                if !read_at(ord_rva, &mut u16_buf) {
                    return None;
                }
                let ord = u16::from_le_bytes(u16_buf) as usize;
                if ord >= num_functions {
                    return None;
                }
                let func_entry_rva = addr_funcs.checked_add(ord.checked_mul(4)?)?;
                if !read_at(func_entry_rva, &mut u32_buf) {
                    return None;
                }
                let func_rva = u32::from_le_bytes(u32_buf);
                let func_rva_usize = func_rva as usize;
                if func_rva == 0 || func_rva_usize >= image_size {
                    return None;
                }
                // Reject forwarded exports whose RVA points to an ASCII forwarder string inside
                // the Export Directory range (`export_rva..export_rva + export_size`).
                if func_rva_usize >= export_rva && func_rva_usize < export_end {
                    return None;
                }
                return Some(func_rva);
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
    const ERROR_BAD_LENGTH: DWORD = 24;
    const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
    const ERROR_ALREADY_EXISTS: DWORD = 183;
    const ERROR_SERVICE_DOES_NOT_EXIST: DWORD = 1060;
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
    const TOKEN_QUERY: DWORD = 0x0008;
    const TOKEN_USER_CLASS: DWORD = 1;
    const SDDL_REVISION_1: DWORD = 1;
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
    struct SECURITY_ATTRIBUTES {
        n_length: DWORD,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: BOOL,
    }

    #[repr(C)]
    struct SID_AND_ATTRIBUTES {
        sid: *mut c_void,
        attributes: DWORD,
    }

    #[repr(C)]
    struct TOKEN_USER {
        user: SID_AND_ATTRIBUTES,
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
        fn GetCurrentProcess() -> HANDLE;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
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
        fn GetWindowThreadProcessId(hwnd: HWND, lpdw_process_id: *mut DWORD) -> DWORD;
        fn GetClientRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
        fn ClientToScreen(hwnd: HWND, lp_point: *mut POINT) -> BOOL;
        fn MapVirtualKeyW(u_code: u32, u_map_type: u32) -> u32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: HANDLE,
            desired_access: DWORD,
            token_handle: *mut HANDLE,
        ) -> BOOL;
        fn GetTokenInformation(
            token_handle: HANDLE,
            token_information_class: DWORD,
            token_information: *mut c_void,
            token_information_length: DWORD,
            return_length: *mut DWORD,
        ) -> BOOL;
        fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> BOOL;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: DWORD,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut DWORD,
        ) -> BOOL;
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

    /// RAII Win32 kernel handle wrapper that closes its handle on drop.
    pub(crate) struct ProcessHandle(HANDLE);

    impl ProcessHandle {
        pub(crate) fn open_for_attach(pid: u32) -> Result<Self, VirtInputError> {
            // SAFETY: Opening `pid` once with query + injection rights; closed in `Drop`.
            let h = unsafe {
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
            if h == 0 {
                // SAFETY: Reading Win32 error code immediately after `OpenProcess` failure.
                let err = unsafe { GetLastError() };
                return Err(VirtInputError::InjectFailed {
                    pid,
                    reason: format!("OpenProcess failed (err={err})"),
                });
            }
            Ok(Self(h))
        }

        fn open_query_limited(pid: u32) -> Result<Self, VirtInputError> {
            // SAFETY: Opening `pid` with query-limited permission only; closed in `Drop`.
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if h == 0 {
                // SAFETY: Reading Win32 error code immediately after `OpenProcess` failure.
                let err = unsafe { GetLastError() };
                return Err(VirtInputError::InjectFailed {
                    pid,
                    reason: format!("OpenProcess(QUERY_LIMITED) failed (err={err})"),
                });
            }
            Ok(Self(h))
        }

        #[inline]
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for ProcessHandle {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: `self.0` is an owned Win32 handle opened by `OpenProcess`.
                unsafe { CloseHandle(self.0) };
                self.0 = 0;
            }
        }
    }

    /// RAII owner-only security descriptor (`D:P(A;;GA;;;<current_user_SID>)`) freed via `LocalFree`.
    struct OwnerOnlySecurity {
        sd: *mut c_void,
    }

    impl OwnerOnlySecurity {
        fn new() -> Result<Self, VirtInputError> {
            let mut h_token: HANDLE = 0;
            // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `h_token` is writable.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h_token) } == 0 {
                // SAFETY: Reading Win32 error code after `OpenProcessToken` failure.
                let err = unsafe { GetLastError() };
                return Err(VirtInputError::ShmCreationFailed(format!(
                    "OpenProcessToken failed (err={err})"
                )));
            }
            // Wrap token handle in `ProcessHandle` so `CloseHandle` runs on every return path.
            let token_guard = ProcessHandle(h_token);

            let mut needed: DWORD = 0;
            // SAFETY: Sizing query with null buffer and zero length per Win32 contract.
            let _ = unsafe {
                GetTokenInformation(
                    token_guard.raw(),
                    TOKEN_USER_CLASS,
                    null_mut(),
                    0,
                    &mut needed,
                )
            };
            // SAFETY: Reading Win32 error code after sizing query.
            let size_err = unsafe { GetLastError() };
            if needed < size_of::<TOKEN_USER>() as DWORD
                || (size_err != ERROR_INSUFFICIENT_BUFFER && size_err != 0)
            {
                return Err(VirtInputError::ShmCreationFailed(format!(
                    "GetTokenInformation(TokenUser size) failed (err={size_err})"
                )));
            }

            let words = (needed as usize).div_ceil(size_of::<u64>());
            let mut buf = vec![0u64; words];
            let buf_bytes = (buf.len() * size_of::<u64>()) as DWORD;
            // SAFETY: `buf` is 8-byte aligned and holds at least `needed` writable bytes.
            if unsafe {
                GetTokenInformation(
                    token_guard.raw(),
                    TOKEN_USER_CLASS,
                    buf.as_mut_ptr().cast(),
                    buf_bytes,
                    &mut needed,
                )
            } == 0
            {
                // SAFETY: Reading Win32 error code.
                let err = unsafe { GetLastError() };
                return Err(VirtInputError::ShmCreationFailed(format!(
                    "GetTokenInformation(TokenUser) failed (err={err})"
                )));
            }

            // SAFETY: `buf` was populated with a valid `TOKEN_USER` struct by `GetTokenInformation`.
            let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).user.sid };
            let mut sid_w_ptr: *mut u16 = null_mut();
            // SAFETY: `sid` points into `buf` and `sid_w_ptr` receives a `LocalAlloc` UTF-16 string.
            if unsafe { ConvertSidToStringSidW(sid, &mut sid_w_ptr) } == 0 || sid_w_ptr.is_null() {
                // SAFETY: Reading Win32 error code.
                let err = unsafe { GetLastError() };
                return Err(VirtInputError::ShmCreationFailed(format!(
                    "ConvertSidToStringSidW failed (err={err})"
                )));
            }

            let sid_str = {
                let mut len = 0usize;
                // SAFETY: `sid_w_ptr` is a NUL-terminated UTF-16 string allocated by `ConvertSidToStringSidW`.
                unsafe {
                    while len < 256 && *sid_w_ptr.add(len) != 0 {
                        len += 1;
                    }
                    let slice = core::slice::from_raw_parts(sid_w_ptr, len);
                    let s = String::from_utf16_lossy(slice);
                    LocalFree(sid_w_ptr.cast());
                    s
                }
            };

            let sddl = format!("D:P(A;;GA;;;{sid_str})");
            let sddl_w = to_wide_null(&sddl);
            let mut sd: *mut c_void = null_mut();
            // SAFETY: `sddl_w` is NUL-terminated UTF-16; `sd` receives a `LocalAlloc` descriptor.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            } == 0
                || sd.is_null()
            {
                // SAFETY: Reading Win32 error code.
                let err = unsafe { GetLastError() };
                return Err(VirtInputError::ShmCreationFailed(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed (err={err})"
                )));
            }

            Ok(Self { sd })
        }

        fn as_security_attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                n_length: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
                lp_security_descriptor: self.sd,
                b_inherit_handle: 0,
            }
        }
    }

    impl Drop for OwnerOnlySecurity {
        fn drop(&mut self) {
            if !self.sd.is_null() {
                // SAFETY: `self.sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                unsafe { LocalFree(self.sd) };
                self.sd = null_mut();
            }
        }
    }

    pub(crate) fn get_tick_count_64() -> u64 {
        // SAFETY: `GetTickCount64` has no invariants or pointer arguments.
        unsafe { GetTickCount64() }
    }

    pub(crate) fn map_vk_to_scan(vk: u16) -> u32 {
        // SAFETY: `MapVirtualKeyW` has only scalar arguments.
        unsafe { MapVirtualKeyW(vk as u32, 0) }
    }

    pub(crate) fn set_event(h_event: isize) {
        if h_event != 0 {
            // SAFETY: Caller passes a valid Win32 event handle.
            unsafe { SetEvent(h_event) };
        }
    }

    pub(crate) fn hwnd_belongs_to_pid(hwnd: isize, pid: u32) -> bool {
        if hwnd == 0 || pid == 0 {
            return false;
        }
        // SAFETY: `IsWindow` safely validates any arbitrary `HWND` value.
        if unsafe { IsWindow(hwnd) } == 0 {
            return false;
        }
        let mut owner_pid: DWORD = 0;
        // SAFETY: `owner_pid` is a valid writable `DWORD`.
        let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut owner_pid) };
        tid != 0 && owner_pid == pid
    }

    pub(crate) fn client_to_screen_norm(hwnd: isize, nx: f32, ny: f32) -> Option<(i32, i32)> {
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
        let sec = OwnerOnlySecurity::new()?;
        let sa = sec.as_security_attributes();
        let sa_ptr = (&sa as *const SECURITY_ATTRIBUTES).cast::<c_void>();
        let shm_w = to_wide_null(&shm_name_with_prefix(prefix, pid));
        let evt_w = to_wide_null(&event_name_with_prefix(prefix, pid));
        let sz = size_of::<SharedVirtInputState>() as DWORD;

        // SAFETY: `sa_ptr` points to a valid `SECURITY_ATTRIBUTES` with an owner-only DACL and
        // `shm_w` is NUL-terminated UTF-16.
        let h_map = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                sa_ptr,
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

        // SAFETY: `sa_ptr` holds the owner-only DACL and `evt_w` is NUL-terminated UTF-16.
        let h_event = unsafe { CreateEventW(sa_ptr, 0, 0, evt_w.as_ptr()) };
        if h_event == 0 {
            // SAFETY: Reading error and releasing `view` and `h_map` when `CreateEventW` fails.
            let err = unsafe {
                let e = GetLastError();
                UnmapViewOfFile(view);
                CloseHandle(h_map);
                e
            };
            return Err(VirtInputError::ShmCreationFailed(format!(
                "CreateEventW failed (err={err})"
            )));
        }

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
        let sec = OwnerOnlySecurity::new()?;
        let sa = sec.as_security_attributes();
        let sa_ptr = (&sa as *const SECURITY_ATTRIBUTES).cast::<c_void>();
        let shm_w = to_wide_null(&audio_shm_name_with_prefix(prefix, pid));
        let sz = size_of::<AudioTapSharedState>() as DWORD;

        // SAFETY: `sa_ptr` holds the owner-only DACL and `shm_w` is NUL-terminated UTF-16.
        let h_map = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                sa_ptr,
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

    type FnIsWow64Process2 = unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> BOOL;

    pub(crate) fn detect_process_arch_handle(
        pid: u32,
        proc_handle: &ProcessHandle,
    ) -> Result<ProcessArch, VirtInputError> {
        let h_proc = proc_handle.raw();
        let k32_w = to_wide_null("kernel32.dll");
        // SAFETY: Resolving optional `IsWow64Process2` from always-loaded `kernel32.dll`.
        let p_is_wow64_2 = unsafe {
            let h_k32 = GetModuleHandleW(k32_w.as_ptr());
            GetProcAddress(h_k32, c"IsWow64Process2".as_ptr().cast())
        };

        if !p_is_wow64_2.is_null() {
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
        }
    }

    /// Detects whether target `pid` is a 64-bit (`X64`) or 32-bit WoW64 (`X86`) process using
    /// `IsWow64Process2` (with automatic fallback to `IsWow64Process`).
    pub fn detect_process_arch(pid: u32) -> Result<ProcessArch, VirtInputError> {
        let proc_handle = ProcessHandle::open_query_limited(pid)?;
        detect_process_arch_handle(pid, &proc_handle)
    }

    fn find_remote_wow64_kernel32_base(pid: u32) -> Result<(usize, usize), VirtInputError> {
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
            let mut fallback_mod: Option<(usize, usize)> = None;
            let mut syswow64_mod: Option<(usize, usize)> = None;

            // SAFETY: `entry.dw_size` is initialized per Win32 contract.
            if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
                loop {
                    let mod_name = utf16_cstr_to_string(&entry.sz_module);
                    if mod_name.eq_ignore_ascii_case("kernel32.dll") {
                        let base = entry.mod_base_addr as usize;
                        let size = entry.mod_base_size as usize;
                        if base > 0 && size >= 0x100 && (base as u64) < 0x1_0000_0000u64 {
                            let exe_path = utf16_cstr_to_string(&entry.sz_exe_path);
                            if exe_path.to_ascii_lowercase().contains("syswow64") {
                                syswow64_mod = Some((base, size));
                                break;
                            }
                            if fallback_mod.is_none() {
                                fallback_mod = Some((base, size));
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
            if let Some(found) = syswow64_mod.or(fallback_mod) {
                return Ok(found);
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
        let (k32_base, k32_size) = find_remote_wow64_kernel32_base(pid)?;
        let rva = find_pe32_export_rva(
            |rva, buf| {
                let Some(end) = rva.checked_add(buf.len()) else {
                    return false;
                };
                if end > k32_size {
                    return false;
                }
                let Some(addr) = k32_base.checked_add(rva) else {
                    return false;
                };
                let mut read = 0usize;
                // SAFETY: `addr..addr + buf.len()` is bounds-checked within remote `kernel32.dll`
                // and `buf` is a writable byte slice.
                let ok = unsafe {
                    ReadProcessMemory(
                        h_proc,
                        addr as *const c_void,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        &mut read,
                    )
                };
                ok != 0 && read == buf.len()
            },
            k32_size,
            "LoadLibraryW",
        )
        .ok_or_else(|| VirtInputError::InjectFailed {
            pid,
            reason: format!(
                "failed to resolve 32-bit LoadLibraryW export from remote kernel32.dll at 0x{k32_base:X}"
            ),
        })?;
        let addr =
            k32_base
                .checked_add(rva as usize)
                .ok_or_else(|| VirtInputError::InjectFailed {
                    pid,
                    reason: format!("overflow computing LoadLibraryW address at 0x{k32_base:X}"),
                })?;
        Ok(addr as *const c_void)
    }

    pub(crate) fn inject_dll_for_arch_handle(
        pid: u32,
        proc_handle: &ProcessHandle,
        target_arch: ProcessArch,
        dll_path: &Path,
    ) -> Result<(), VirtInputError> {
        match pe_file_arch(dll_path) {
            Some(dll_arch) if dll_arch == target_arch => {}
            Some(dll_arch) => {
                return Err(VirtInputError::UnsupportedArchitecture {
                    pid,
                    detail: format!(
                        "target is {target_arch:?} but resolved hook DLL {} is {dll_arch:?}",
                        dll_path.display()
                    ),
                });
            }
            None => {
                return Err(VirtInputError::UnsupportedArchitecture {
                    pid,
                    detail: format!(
                        "resolved hook DLL {} is not a valid x86/x64 PE image",
                        dll_path.display()
                    ),
                });
            }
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
        let clean_str = strip_win32_verbatim_prefix(&path_str);
        let wide_path = to_wide_null(&clean_str);
        let byte_len = wide_path.len() * size_of::<u16>();
        let h_proc = proc_handle.raw();

        let load_lib: *const c_void = if target_arch == host_arch {
            let k32_w = to_wide_null("kernel32.dll");
            // SAFETY: Looking up `LoadLibraryW` export in always-loaded `kernel32.dll`.
            unsafe {
                let h_k32 = GetModuleHandleW(k32_w.as_ptr());
                GetProcAddress(h_k32, c"LoadLibraryW".as_ptr() as *const u8)
            }
        } else {
            resolve_remote_wow64_load_library_w(pid, h_proc)?
        };
        if load_lib.is_null() {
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
            // SAFETY: Reading Win32 error code immediately after `VirtualAllocEx` failure.
            let err = unsafe { GetLastError() };
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!("VirtualAllocEx failed (err={err})"),
            });
        }
        if target_arch == ProcessArch::X86 && (remote_mem as usize as u64) >= 0x1_0000_0000u64 {
            // SAFETY: Cleaning up unexpected high-address allocation before failing.
            unsafe { VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE) };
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
            // SAFETY: Cleaning up remote memory on write failure.
            let err = unsafe {
                let e = GetLastError();
                VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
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
            // SAFETY: Cleaning up remote memory on thread creation failure.
            let err = unsafe {
                let e = GetLastError();
                VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
                e
            };
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!("CreateRemoteThread failed (err={err})"),
            });
        }

        // SAFETY: Waiting for remote `LoadLibraryW` to finish before freeing `remote_mem`.
        let wait_res = unsafe { WaitForSingleObject(h_thread, 5_000) };
        // SAFETY: Releasing thread handle and remote buffer (only free `remote_mem` if thread completed).
        unsafe {
            CloseHandle(h_thread);
            if wait_res == WAIT_OBJECT_0 {
                VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
            }
        }
        if wait_res != WAIT_OBJECT_0 {
            return Err(VirtInputError::InjectFailed {
                pid,
                reason: format!("LoadLibraryW remote thread wait returned {wait_res}"),
            });
        }
        Ok(())
    }

    pub(crate) fn query_process_image_path_handle(proc_handle: &ProcessHandle) -> Option<PathBuf> {
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as DWORD;
        // SAFETY: `proc_handle` is a valid open process handle and `buf` holds `size` writable u16s.
        let ok = unsafe {
            QueryFullProcessImageNameW(proc_handle.raw(), 0, buf.as_mut_ptr(), &mut size)
        };
        if ok != 0 && size > 0 {
            Some(PathBuf::from(String::from_utf16_lossy(
                &buf[..size as usize],
            )))
        } else {
            None
        }
    }

    pub(crate) fn query_process_image_path(pid: u32) -> Option<PathBuf> {
        let proc_handle = ProcessHandle::open_query_limited(pid).ok()?;
        query_process_image_path_handle(&proc_handle)
    }

    pub(crate) fn enumerate_running_process_names() -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        // SAFETY: Standard Toolhelp32 process snapshot.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            // SAFETY: Reading Win32 error code immediately after snapshot failure.
            let err = unsafe { GetLastError() };
            return Err(format!(
                "CreateToolhelp32Snapshot(PROCESS) failed (err={err})"
            ));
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
        Ok(out)
    }

    pub(crate) fn enumerate_process_module_names(pid: u32) -> Result<Vec<String>, String> {
        if pid == 0 {
            return Err("invalid pid 0 for module snapshot".to_string());
        }
        let mut snap = INVALID_HANDLE_VALUE;
        let mut last_err = 0u32;
        for attempt in 0..8 {
            // SAFETY: Standard Toolhelp32 module snapshot for `pid`.
            let s =
                unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
            if s != INVALID_HANDLE_VALUE && s != 0 {
                snap = s;
                break;
            }
            // SAFETY: Reading Win32 error code immediately after snapshot failure.
            last_err = unsafe { GetLastError() };
            if last_err == ERROR_BAD_LENGTH && attempt + 1 < 8 {
                std::thread::sleep(std::time::Duration::from_millis(15));
                continue;
            }
            break;
        }
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return Err(format!(
                "CreateToolhelp32Snapshot(MODULE, pid={pid}) failed (err={last_err})"
            ));
        }

        let mut out = Vec::new();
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
        Ok(out)
    }

    pub(crate) fn enumerate_running_anticheat_services() -> Result<Vec<String>, String> {
        let mut running = Vec::new();
        // SAFETY: Connecting to local SCM with read-only `SC_MANAGER_CONNECT`.
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm == 0 {
            // SAFETY: Reading Win32 error code immediately after `OpenSCManagerW` failure.
            let err = unsafe { GetLastError() };
            return Err(format!("OpenSCManagerW failed (err={err})"));
        }
        for &svc_name in ANTICHEAT_SERVICE_NAMES {
            let w = to_wide_null(svc_name);
            // SAFETY: `w` is NUL-terminated UTF-16; querying status only.
            let h_svc = unsafe { OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_STATUS) };
            if h_svc == 0 {
                // SAFETY: Reading Win32 error code immediately after `OpenServiceW` failure.
                let err = unsafe { GetLastError() };
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    continue;
                }
                // SAFETY: Closing SCM handle before returning fail-closed error.
                unsafe { CloseServiceHandle(scm) };
                return Err(format!("OpenServiceW({svc_name}) failed (err={err})"));
            }
            // SAFETY: `SERVICE_STATUS` is plain integer fields.
            let mut st: SERVICE_STATUS = unsafe { zeroed() };
            // SAFETY: `h_svc` is valid and `st` is writable.
            let ok = unsafe { QueryServiceStatus(h_svc, &mut st) };
            // SAFETY: Closing service handle.
            unsafe { CloseServiceHandle(h_svc) };
            if ok == 0 {
                // SAFETY: Reading error and closing SCM handle before returning fail-closed error.
                let err = unsafe {
                    let e = GetLastError();
                    CloseServiceHandle(scm);
                    e
                };
                return Err(format!("QueryServiceStatus({svc_name}) failed (err={err})"));
            }
            if st.dw_current_state == SERVICE_RUNNING {
                running.push(svc_name.to_string());
            }
        }
        // SAFETY: Closing SCM handle.
        unsafe { CloseServiceHandle(scm) };
        Ok(running)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub(crate) struct ProcessHandle;

    impl ProcessHandle {
        pub(crate) fn open_for_attach(_pid: u32) -> Result<Self, VirtInputError> {
            Err(VirtInputError::UnsupportedPlatform)
        }
    }

    pub(crate) fn get_tick_count_64() -> u64 {
        0
    }
    pub(crate) fn map_vk_to_scan(_vk: u16) -> u32 {
        0
    }
    pub(crate) fn set_event(_h_event: isize) {}
    pub(crate) fn hwnd_belongs_to_pid(_hwnd: isize, _pid: u32) -> bool {
        false
    }
    pub(crate) fn client_to_screen_norm(_hwnd: isize, _nx: f32, _ny: f32) -> Option<(i32, i32)> {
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
    pub(crate) fn detect_process_arch_handle(
        _pid: u32,
        _proc_handle: &ProcessHandle,
    ) -> Result<ProcessArch, VirtInputError> {
        Err(VirtInputError::UnsupportedPlatform)
    }
    pub fn detect_process_arch(_pid: u32) -> Result<ProcessArch, VirtInputError> {
        Err(VirtInputError::UnsupportedPlatform)
    }
    pub(crate) fn inject_dll_for_arch_handle(
        _pid: u32,
        _proc_handle: &ProcessHandle,
        _target_arch: ProcessArch,
        _dll_path: &Path,
    ) -> Result<(), VirtInputError> {
        Err(VirtInputError::UnsupportedPlatform)
    }
    pub(crate) fn query_process_image_path_handle(_proc_handle: &ProcessHandle) -> Option<PathBuf> {
        None
    }
    pub(crate) fn query_process_image_path(_pid: u32) -> Option<PathBuf> {
        None
    }
    pub(crate) fn enumerate_running_process_names() -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
    pub(crate) fn enumerate_process_module_names(_pid: u32) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
    pub(crate) fn enumerate_running_anticheat_services() -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
}

pub use imp::*;
