# virt-input

Windows isolated virtual input stack. Drives target windows (desktop apps, Electron/CEF, Unity/Unreal/Godot/SDL2, 32-bit WoW64) without taking the host cursor, keyboard focus, or physical gamepad.

> [!IMPORTANT]
> **Terms of Service:** Follow the ToS/EULA of any game or app you target. Do not use this to bypass anti-cheat or automate prohibited online games. The built-in guard is a safeguard only; compliance is your responsibility.

## Crates

| Crate | Kind | Role | Key deps |
|---|---|---|---|
| `virt-input-protocol` | `rlib` | Fixed-width v3 shared-memory IPC, SPSC ring, XInput state, `KAUD` audio constants | None (`std` only) |
| `virt-input-hook` | `cdylib` | Target-side hook DLL (`x64`/`x86`) for Win32, RawInput, XInput, DirectInput 8, and opt-in `--features wasapi-audio-tap` (`ole32.dll` unlinked by default) | `virt-input-protocol`, `minhook` |
| `virt-input-host` | `rlib` | Multi-session controller, 4-layer anti-cheat guard, timing/coordinate modes, and `x64`/`WoW64` injector | `virt-input-protocol`, opt `serde` |
| `virt-input-cli` | `bin` | One-shot CLI and persistent stdin/stdout JSONL `session` bridge | `virt-input-host`, `clap`, `serde_json` |
| `virt-input-capi` | `cdylib` | C-ABI library (`virt_input_capi.dll`) and `include/virt_input.h` | `virt-input-host` |

## Build

```powershell
# Hook DLL (x64, no ole32/COM)
cargo build --release -p virt-input-hook

# Hook DLL with WASAPI KAUD audio tap
cargo build --release -p virt-input-hook --features wasapi-audio-tap

# 32-bit (WoW64) hook DLL
rustup target add i686-pc-windows-msvc
cargo build --release --target i686-pc-windows-msvc -p virt-input-hook

# CLI and C-ABI library
cargo build --release -p virt-input-cli -p virt-input-capi
```

### DLL Resolution (`virt-input-host`)
- **64-bit:** `dll_path` → `VIRT_INPUT_HOOK_DLL` / `VIRT_INPUT_DLL` → `exe_dir/virt_input_hook.dll` (+ `exe_dir/..` under Cargo `deps/` or `examples/`). Debug builds also check CWD `target/{release,debug}/`.
- **32-bit WoW64:** `dll_path_x86` (or PE32 `dll_path`) → `VIRT_INPUT_HOOK_DLL_X86` / `VIRT_INPUT_DLL_X86` → `exe_dir/virt_input_hook_x86.dll` (+ `exe_dir/..` under Cargo `deps/` or `examples/`) → `<target_dir>/i686-pc-windows-msvc/release/virt_input_hook.dll` from Cargo profile dirs. Debug builds also check `i686-pc-windows-msvc/debug/` and CWD `target/`.

## Usage

### Rust (`virt-input-host`)
```rust
use virt_input_host::{
    AttachConfig, CoordSpace, GAMEPAD_BTN_A, GamepadState, MouseButton, TimingProfile,
    VirtInputSession,
};

let mut cfg = AttachConfig::new(pid, hwnd);
cfg.timing = TimingProfile::DesktopUi;
cfg.coord_space = CoordSpace::Client;

let session = VirtInputSession::attach(cfg)?;
session.send_mouse_click(320, 240, MouseButton::Left)?;
session.send_text_unicode("Hello 日本語😀")?;
session.send_gamepad_state(0, GamepadState { buttons: GAMEPAD_BTN_A, right_trigger: 255, ..Default::default() })?;
session.detach(); // also runs on Drop
```

### CLI / JSONL (`virt-input-cli`)
```powershell
virt-input-cli session --pid 12345 --hwnd 0x1A0F20 --policy target-only --coord client
# stdin -> 1 JSON command/line; stdout -> 1 JSON reply/line:
# {"cmd":"click","x":140,"y":95,"button":"left"}
# {"cmd":"text","text":"日本語入力😀"}
# {"cmd":"gamepad","user_index":0,"buttons":4096,"right_trigger":200}
# {"cmd":"quit"}
```
Full command reference: `crates/virt-input-cli/README.md`.

### C / C++ / FFI (`virt-input-capi`)
Include `crates/virt-input-capi/include/virt_input.h` and load `virt_input_capi.dll`:
```c
#include "virt_input.h"

VirtInputAttachOptions opts = virt_input_default_attach_options(pid, hwnd);
opts.coord_space = VIRT_INPUT_COORD_CLIENT;

VirtInputHandle *h = NULL;
if (virt_input_attach(&opts, &h) == VIRT_INPUT_OK) {
    virt_input_send_mouse_click(h, 160, 110, VIRT_INPUT_BTN_LEFT);
    virt_input_send_text_utf8(h, "Hello 日本語", VIRT_INPUT_NUL_TERMINATED);
    virt_input_detach(h);
}
```

## Safety Guarantees
- **Anti-cheat guard:** Blocks before injection if anti-cheat processes, services, modules, or game-folder binaries are detected (`Strict` by default).
- **Safe teardown:** Zero `static mut`; in-flight detour guards prevent shared-memory use-after-free on detach.
- **Same-PID re-attach:** Generation handshaking supports repeated attach/detach cycles without double-hooking.
- **x64 / x86 ABI parity:** Fixed-width shared-memory layouts are unit-tested on both `x86_64` and `i686`.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Copyright (c) 2026 ChanyaVRC.
