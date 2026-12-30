# `virt-input-cli`

Standalone CLI and persistent JSONL session bridge for isolated Windows virtual input (`virt-input-host` + `virt_input_hook.dll`).

## Build

```sh
cargo build --release -p virt-input-hook -p virt-input-cli
```

Both `virt_input_hook.dll` and `virt-input-cli.exe` are placed in `target/release/`.

## Single-Shot Subcommands

Each single-shot command attaches, waits briefly (up to 200 ms) for queued events to drain on the target UI thread, and detaches on exit. Stateful one-shot commands (`gamepad` and `key --action down`) accept `--hold-ms <ms>` (default `100`) to hold the input before detaching; **use `session` mode for continuous holds**.

```sh
virt-input-cli status --pid 12345 --hwnd 0x001A04B2 --policy target-only
virt-input-cli click  --pid 12345 --hwnd 0x001A04B2 --x 240 --y 180 --coord client
virt-input-cli text   --pid 12345 --hwnd 0x001A04B2 "こんにちは😀"
virt-input-cli key    --pid 12345 --hwnd 0x001A04B2 --vk 0x20 --action tap
virt-input-cli key    --pid 12345 --hwnd 0x001A04B2 --vk 0x57 --action down --hold-ms 250
virt-input-cli hwheel --pid 12345 --hwnd 0x001A04B2 --delta 2
virt-input-cli gamepad --pid 12345 --hwnd 0x001A04B2 --user 0 --buttons 0x1000 --lx 16000 --hold-ms 150
```

## Persistent JSONL Session Mode (`session`)

Keeps a single attached session alive across stdin/stdout lines (one JSON object per line, flushed immediately) and cleanly detaches on `detach`, `quit`, or EOF:

```sh
virt-input-cli session --pid 12345 --hwnd 0x001A04B2 --policy target-only --coord client
```

### Example JSONL Commands

```json
{"cmd":"click","x":120,"y":85,"button":"left"}
{"cmd":"text","text":"日本語入力テスト"}
{"cmd":"gamepad","user_index":0,"buttons":4096,"left_trigger":200,"thumb_lx":15000}
{"cmd":"gamepad_vibration","user_index":0}
{"cmd":"status"}
{"cmd":"release_all"}
{"cmd":"quit"}
```

Supported `cmd` values: `move`, `click`, `dblclick`, `drag`, `button`, `wheel`, `hwheel`, `relative`, `key`, `syskey`, `text`, `gamepad`, `gamepad_vibration`, `retarget`, `release_all`, `status`, `detach`, `quit`.
