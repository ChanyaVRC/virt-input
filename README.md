# virt-input

A modular, zero-application-dependency Windows isolated virtual input stack that drives target
processes (desktop applications, browsers/CEF/Electron, Unity/Unreal/Godot/SDL2 engines, and
32-bit WoW64 binaries) without stealing the host OS cursor, keyboard focus, or physical gamepad
state.

> [!IMPORTANT]
> **Terms of Service & Responsible Use:** Always follow the Terms of Service (ToS), EULA, and rules
> of any game, application, or platform you target. Do **not** use this software to bypass
> anti-cheat systems, automate online/multiplayer games where automation is prohibited, or violate
> third-party terms. The built-in anti-cheat guard is a safety precaution only—you are solely
> responsible for ensuring your use is permitted.

---

## Crate Architecture

| Crate | Kind | Role | Dependencies |
|---|---|---|---|
| `virt-input-protocol` | `rlib` | Fixed-width `#[repr(C)]` v3 shared-memory ABI (`4,864 B`), SPSC ring buffer, generation re-attach handshake, 4-slot lock-free XInput state, and separated `AudioTapSharedState` + `KAUD` v1 UDP constants | **None** (`core` / `std` only) |
| `virt-input-hook` | `cdylib` | Target-side hook DLL (`x64` & `x86` / WoW64). Hooks Win32 focus/cursor/keyboard/message-pos/window-state/child-routing, RawInput (`GetRawInputData` & `GetRawInputBuffer`), lazy XInput (`xinput1_4`/`1_3`/`9_1_0`), and lazy DirectInput 8 (`dinput8.dll`). Optional `--features wasapi-audio-tap` adds Pre-Mute WASAPI `KAUD` capture (`ole32.dll` is **not** linked in default builds). | `virt-input-protocol`, `minhook` |
| `virt-input-host` | `rlib` | Multi-session host controller (`VirtInputSession`), configurable 4-layer anti-cheat guard (`Strict` / `TargetOnly` / `Disabled`), timing profiles, coordinate spaces (`Screen` / `Client` / `Normalized`), automatic `x64` vs `x86` WoW64 detection (`IsWow64Process2`), and PE32 remote `LoadLibraryW` cross-arch injection | `virt-input-protocol`, optional `serde` |
| `virt-input-cli` | `bin` | Standalone CLI (`status`, `click`, `dblclick`, `move`, `drag`, `text`, `key`, `wheel`, `hwheel`, `relative`, `gamepad`) plus persistent stdin/stdout **JSONL `session`** bridge for Python/Node/shell automation | `virt-input-host`, `clap`, `serde`, `serde_json` |
| `virt-input-capi` | `cdylib` + `rlib` | Stable `extern "C"` shared library (`virt_input_capi.dll`) and C99/C++ header (`crates/virt-input-capi/include/virt_input.h`) with `catch_unwind`, `struct_size` versioning, pointer/UTF-8 validation, and thread-local `virt_input_last_error` | `virt-input-host` |

---

## Building (x64 + 32-bit WoW64)

```powershell
# 1. Pure input hook DLL (x64, zero ole32/COM dependency)
cargo build --release -p virt-input-hook

# 2. Optional: hook DLL with Pre-Mute WASAPI KAUD audio tap
cargo build --release -p virt-input-hook --features wasapi-audio-tap

# 3. Optional: 32-bit (x86 / WoW64) hook DLL for 32-bit target processes
rustup target add i686-pc-windows-msvc
cargo build --release --target i686-pc-windows-msvc -p virt-input-hook

# 4. Standalone CLI & C-ABI shared library
cargo build --release -p virt-input-cli -p virt-input-capi
```

### DLL Resolution Order (`virt-input-host`)
- **64-bit targets**: `AttachConfig::dll_path` -> `VIRT_INPUT_HOOK_DLL` / `VIRT_INPUT_DLL` -> `exe_dir/virt_input_hook.dll` (and `exe_dir/../virt_input_hook.dll` only when `exe_dir` is Cargo's `deps/` or `examples/`). Debug builds only (`#[cfg(debug_assertions)]`) also fall back to CWD `target/{release,debug}/virt_input_hook.dll`.
- **32-bit WoW64 targets**: `AttachConfig::dll_path_x86` (or `dll_path` if PE32) -> `VIRT_INPUT_HOOK_DLL_X86` / `VIRT_INPUT_DLL_X86` -> `exe_dir/virt_input_hook_x86.dll` (and `exe_dir/../virt_input_hook_x86.dll` only for Cargo `deps/` or `examples/`) -> `<target_dir>/i686-pc-windows-msvc/release/virt_input_hook.dll` when run from a Cargo `release/` or `debug/` profile directory. Debug builds only (`#[cfg(debug_assertions)]`) also check `<target_dir>/i686-pc-windows-msvc/debug/virt_input_hook.dll`, CWD `target/i686-pc-windows-msvc/{release,debug}/virt_input_hook.dll`, and CWD `target/{release,debug}/virt_input_hook_x86.dll`.

---

## Usage Examples

### Rust (`virt-input-host`)
```rust
use virt_input_host::{
    AntiCheatPolicy, AttachConfig, CoordSpace, GAMEPAD_BTN_A, GamepadState, MouseButton,
    TimingProfile, VirtInputSession,
};

let mut cfg = AttachConfig::new(target_pid, target_hwnd);
cfg.guard_policy = AntiCheatPolicy::Strict;
cfg.timing = TimingProfile::DesktopUi;
cfg.coord_space = CoordSpace::Client;

let session = VirtInputSession::attach(cfg)?;
session.send_mouse_click(320, 240, MouseButton::Left)?;
session.send_text_unicode("Hello 日本語😀")?;
session.send_gamepad_state(0, GamepadState {
    buttons: GAMEPAD_BTN_A,
    right_trigger: 255,
    ..Default::default()
})?;
session.detach(); // also runs cleanly on Drop
```

### CLI / JSONL Streaming (`virt-input-cli`)
```powershell
virt-input-cli session --pid 12345 --hwnd 0x1A0F20 --policy target-only --coord client
# stdin -> 1 JSON command per line; stdout -> 1 JSON reply per line:
# {"cmd":"click","x":140,"y":95,"button":"left"}
# {"cmd":"text","text":"日本語入力😀"}
# {"cmd":"gamepad","user_index":0,"buttons":4096,"right_trigger":200}
# {"cmd":"status"}
# {"cmd":"quit"}
```
See `crates/virt-input-cli/README.md` for the full command reference.

### C / C++ / C# / Python `ctypes` (`virt-input-capi`)
Include `crates/virt-input-capi/include/virt_input.h` and link/load `virt_input_capi.dll`:
```c
#include "virt_input.h"

VirtInputAttachOptions opts = virt_input_default_attach_options(pid, hwnd);
opts.coord_space = VIRT_INPUT_COORD_CLIENT;

VirtInputHandle *handle = NULL;
if (virt_input_attach(&opts, &handle) == VIRT_INPUT_OK) {
    virt_input_send_mouse_click(handle, 160, 110, VIRT_INPUT_BTN_LEFT);
    virt_input_send_text_utf8(handle, "Hello 日本語", VIRT_INPUT_NUL_TERMINATED);
    virt_input_detach(handle);
}
```

---

## Safety & Isolation Guarantees
- **Structural Anti-Cheat Guard**: Refuses injection before `OpenProcess` whenever anti-cheat processes, services, target modules, or target directory binaries are detected (`Strict` default; configurable `TargetOnly` / `Disabled` for controlled test harnesses).
- **Zero `static mut`**: All shared state uses fixed-width atomics, thread-local stacks, or `OnceLock<Mutex<_>>`, with in-flight detour guards preventing shared-memory use-after-free on teardown.
- **Same-PID Re-attach**: Generation handshaking (`host_generation` / `dll_generation`) allows repeated `attach` -> `detach` -> `attach` cycles on the same PID without corrupting shared memory or double-hooking.
- **Cross-Architecture ABI Parity**: `virt-input-protocol` unit tests enforce identical struct sizes, alignments, and field offsets on both `x86_64-pc-windows-msvc` and `i686-pc-windows-msvc`.

---

## License

Dual-licensed under either of:

- MIT License (`LICENSE-MIT`)
- Apache License, Version 2.0 (`LICENSE-APACHE`)

at your option. Copyright (c) 2026 ChanyaVRC.
