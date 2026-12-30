//! Standalone CLI & JSONL session bridge for `virt-input-host`.
//!
//! Enables external scripts, bots, Python/Node runtimes, and QA harnesses to drive isolated
//! virtual input sessions via single-shot subcommands or persistent stdin/stdout JSONL.

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use virt_input_host::{
    AntiCheatPolicy, AttachConfig, CoordSpace, GamepadState, MouseButton, TimingProfile,
    VirtInputSession,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPolicy {
    Strict,
    TargetOnly,
    Disabled,
}

impl From<CliPolicy> for AntiCheatPolicy {
    fn from(value: CliPolicy) -> Self {
        match value {
            CliPolicy::Strict => AntiCheatPolicy::Strict,
            CliPolicy::TargetOnly => AntiCheatPolicy::TargetOnly,
            CliPolicy::Disabled => AntiCheatPolicy::Disabled,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTiming {
    Instant,
    DesktopUi,
    GameFrame,
}

impl From<CliTiming> for TimingProfile {
    fn from(value: CliTiming) -> Self {
        match value {
            CliTiming::Instant => TimingProfile::Instant,
            CliTiming::DesktopUi => TimingProfile::DesktopUi,
            CliTiming::GameFrame => TimingProfile::GameFrameDefault,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliCoord {
    Screen,
    Client,
    Normalized,
}

impl From<CliCoord> for CoordSpace {
    fn from(value: CliCoord) -> Self {
        match value {
            CliCoord::Screen => CoordSpace::Screen,
            CliCoord::Client => CoordSpace::Client,
            CliCoord::Normalized => CoordSpace::Normalized,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliButton {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

impl From<CliButton> for MouseButton {
    fn from(value: CliButton) -> Self {
        match value {
            CliButton::Left => MouseButton::Left,
            CliButton::Right => MouseButton::Right,
            CliButton::Middle => MouseButton::Middle,
            CliButton::X1 => MouseButton::X1,
            CliButton::X2 => MouseButton::X2,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeyAction {
    Tap,
    Down,
    Up,
}

#[derive(Debug, Args)]
struct TargetArgs {
    /// Target process ID (PID).
    #[arg(long)]
    pid: u32,
    /// Target window handle (HWND, decimal or `0x` hex).
    #[arg(long, value_parser = parse_isize_flex)]
    hwnd: isize,
    /// Explicit path to 64-bit `virt_input_hook.dll`.
    #[arg(long)]
    dll: Option<PathBuf>,
    /// Explicit path to 32-bit (x86 / WoW64) `virt_input_hook.dll`.
    #[arg(long)]
    dll_x86: Option<PathBuf>,
    /// Anti-cheat guard policy (`strict`, `target-only`, `disabled`).
    #[arg(long, value_enum, default_value_t = CliPolicy::Strict)]
    policy: CliPolicy,
    /// Input pacing profile (`instant`, `desktop-ui`, `game-frame`).
    #[arg(long, value_enum, default_value_t = CliTiming::DesktopUi)]
    timing: CliTiming,
    /// Coordinate space for mouse commands (`screen`, `client`, `normalized`).
    #[arg(long, value_enum, default_value_t = CliCoord::Client)]
    coord: CliCoord,
    /// Spoof `IsWindowVisible` -> TRUE and `IsIconic` -> FALSE for target window.
    #[arg(long)]
    spoof_visibility: bool,
    /// Disable automatic child-HWND hit-testing and routing.
    #[arg(long)]
    no_child_routing: bool,
}

impl TargetArgs {
    fn to_attach_config(&self) -> AttachConfig {
        let mut cfg = AttachConfig::new(self.pid, self.hwnd);
        cfg.dll_path = self.dll.clone();
        cfg.dll_path_x86 = self.dll_x86.clone();
        cfg.guard_policy = self.policy.into();
        cfg.timing = self.timing.into();
        cfg.coord_space = self.coord.into();
        cfg.spoof_window_visibility = self.spoof_visibility;
        cfg.route_child_windows = !self.no_child_routing;
        cfg
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "virt-input-cli",
    version,
    about = "Generic isolated Windows virtual input CLI & JSONL session bridge"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Attach, print live JSON status, and detach.
    Status {
        #[command(flatten)]
        target: TargetArgs,
    },
    /// Move the virtual cursor.
    Move {
        #[command(flatten)]
        target: TargetArgs,
        #[arg(long, allow_hyphen_values = true)]
        x: i32,
        #[arg(long, allow_hyphen_values = true)]
        y: i32,
        #[arg(long, default_value_t = 0)]
        buttons_mask: i32,
    },
    /// Perform a virtual mouse click.
    Click {
        #[command(flatten)]
        target: TargetArgs,
        #[arg(long, allow_hyphen_values = true)]
        x: i32,
        #[arg(long, allow_hyphen_values = true)]
        y: i32,
        #[arg(long, value_enum, default_value_t = CliButton::Left)]
        button: CliButton,
    },
    /// Perform a virtual mouse double-click (`WM_*BUTTONDBLCLK`).
    Dblclick {
        #[command(flatten)]
        target: TargetArgs,
        #[arg(long, allow_hyphen_values = true)]
        x: i32,
        #[arg(long, allow_hyphen_values = true)]
        y: i32,
        #[arg(long, value_enum, default_value_t = CliButton::Left)]
        button: CliButton,
    },
    /// Perform an interpolated virtual mouse drag.
    Drag {
        #[command(flatten)]
        target: TargetArgs,
        #[arg(long, allow_hyphen_values = true)]
        from_x: i32,
        #[arg(long, allow_hyphen_values = true)]
        from_y: i32,
        #[arg(long, allow_hyphen_values = true)]
        to_x: i32,
        #[arg(long, allow_hyphen_values = true)]
        to_y: i32,
        #[arg(long, value_enum, default_value_t = CliButton::Left)]
        button: CliButton,
    },
    /// Send Unicode UTF-8 text via `WM_CHAR` (supports Japanese/CJK and emoji surrogate pairs).
    Text {
        #[command(flatten)]
        target: TargetArgs,
        /// UTF-8 string to send.
        text: String,
    },
    /// Send a virtual key tap, down, or up event.
    Key {
        #[command(flatten)]
        target: TargetArgs,
        /// Win32 Virtual-Key code (decimal or `0x` hex).
        #[arg(long, value_parser = parse_u16_flex)]
        vk: u16,
        #[arg(long, value_enum, default_value_t = KeyAction::Tap)]
        action: KeyAction,
        /// Send `WM_SYSKEYDOWN` / `WM_SYSKEYUP`.
        #[arg(long)]
        sys: bool,
    },
    /// Send vertical mouse wheel scroll notches.
    Wheel {
        #[command(flatten)]
        target: TargetArgs,
        #[arg(long, allow_hyphen_values = true)]
        delta: i32,
    },
    /// Send horizontal mouse wheel scroll notches (`WM_MOUSEHWHEEL`).
    Hwheel {
        #[command(flatten)]
        target: TargetArgs,
        #[arg(long, allow_hyphen_values = true)]
        delta: i32,
    },
    /// Send a relative raw mouse delta `(dx, dy)`.
    Relative {
        #[command(flatten)]
        target: TargetArgs,
        #[arg(long, allow_hyphen_values = true)]
        dx: i32,
        #[arg(long, allow_hyphen_values = true)]
        dy: i32,
    },
    /// Update isolated virtual XInput gamepad state.
    Gamepad {
        #[command(flatten)]
        target: TargetArgs,
        #[arg(long, default_value_t = 0)]
        user: u32,
        #[arg(long, value_parser = parse_u16_flex, default_value_t = 0)]
        buttons: u16,
        #[arg(long, default_value_t = 0)]
        lt: u8,
        #[arg(long, default_value_t = 0)]
        rt: u8,
        #[arg(long, allow_hyphen_values = true, default_value_t = 0)]
        lx: i16,
        #[arg(long, allow_hyphen_values = true, default_value_t = 0)]
        ly: i16,
        #[arg(long, allow_hyphen_values = true, default_value_t = 0)]
        rx: i16,
        #[arg(long, allow_hyphen_values = true, default_value_t = 0)]
        ry: i16,
        /// Disconnect the virtual gamepad slot instead of writing input state.
        #[arg(long)]
        disconnect: bool,
        /// Reset the virtual gamepad slot to neutral while keeping it connected.
        #[arg(long)]
        reset: bool,
    },
    /// Persistent JSONL streaming session (reads 1 JSON command/line on stdin, writes 1 JSON reply/line on stdout).
    Session {
        #[command(flatten)]
        target: TargetArgs,
    },
}

fn parse_u16_flex(raw: &str) -> Result<u16, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).map_err(|e| format!("invalid hex u16 '{s}': {e}"))
    } else {
        s.parse::<u16>()
            .map_err(|e| format!("invalid u16 '{s}': {e}"))
    }
}

fn parse_isize_flex(raw: &str) -> Result<isize, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16)
            .map(|v| v as isize)
            .map_err(|e| format!("invalid hex isize '{s}': {e}"))
    } else {
        s.parse::<isize>()
            .map_err(|e| format!("invalid isize '{s}': {e}"))
    }
}

fn parse_hwnd_value(v: &Value) -> Result<isize, String> {
    if let Some(n) = v.as_i64() {
        return Ok(n as isize);
    }
    if let Some(u) = v.as_u64() {
        return Ok(u as usize as isize);
    }
    if let Some(s) = v.as_str() {
        return parse_isize_flex(s);
    }
    Err("hwnd must be an integer or hex string".to_string())
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum SessionCommand {
    Move {
        x: i32,
        y: i32,
        #[serde(default)]
        buttons_mask: i32,
    },
    Click {
        x: i32,
        y: i32,
        #[serde(default)]
        button: MouseButton,
        #[serde(default)]
        modifiers: Vec<u16>,
    },
    Dblclick {
        x: i32,
        y: i32,
        #[serde(default)]
        button: MouseButton,
    },
    Drag {
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
        #[serde(default)]
        button: MouseButton,
    },
    Button {
        x: i32,
        y: i32,
        #[serde(default)]
        button: MouseButton,
        down: bool,
    },
    Wheel {
        delta: i32,
    },
    Hwheel {
        delta: i32,
    },
    Relative {
        dx: i32,
        dy: i32,
    },
    Key {
        vk: u16,
        down: bool,
    },
    Syskey {
        vk: u16,
        down: bool,
    },
    Text {
        text: String,
    },
    Gamepad {
        #[serde(default)]
        user_index: u32,
        #[serde(default)]
        connected: Option<bool>,
        #[serde(default)]
        reset: bool,
        #[serde(default)]
        buttons: u16,
        #[serde(default)]
        left_trigger: u8,
        #[serde(default)]
        right_trigger: u8,
        #[serde(default)]
        thumb_lx: i16,
        #[serde(default)]
        thumb_ly: i16,
        #[serde(default)]
        thumb_rx: i16,
        #[serde(default)]
        thumb_ry: i16,
    },
    GamepadVibration {
        #[serde(default)]
        user_index: u32,
    },
    Retarget {
        hwnd: Value,
    },
    ReleaseAll,
    Status,
    Detach,
    Quit,
}

fn emit_json(val: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{val}");
    let _ = out.flush();
}

fn handle_session_command(session: &VirtInputSession, cmd: SessionCommand) -> (Value, bool) {
    match cmd {
        SessionCommand::Move { x, y, buttons_mask } => {
            match session.send_mouse_move(x, y, buttons_mask) {
                Ok(()) => (json!({"ok": true}), false),
                Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
            }
        }
        SessionCommand::Click {
            x,
            y,
            button,
            modifiers,
        } => {
            let res = if modifiers.is_empty() {
                session.send_mouse_click(x, y, button)
            } else {
                session.send_mouse_click_with_modifiers(x, y, button, &modifiers)
            };
            match res {
                Ok(()) => (json!({"ok": true}), false),
                Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
            }
        }
        SessionCommand::Dblclick { x, y, button } => {
            match session.send_mouse_double_click(x, y, button) {
                Ok(()) => (json!({"ok": true}), false),
                Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
            }
        }
        SessionCommand::Drag {
            from_x,
            from_y,
            to_x,
            to_y,
            button,
        } => match session.send_mouse_drag(from_x, from_y, to_x, to_y, button) {
            Ok(()) => (json!({"ok": true}), false),
            Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
        },
        SessionCommand::Button { x, y, button, down } => {
            match session.send_mouse_button(x, y, button, down) {
                Ok(()) => (json!({"ok": true}), false),
                Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
            }
        }
        SessionCommand::Wheel { delta } => match session.send_wheel(delta) {
            Ok(()) => (json!({"ok": true}), false),
            Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
        },
        SessionCommand::Hwheel { delta } => match session.send_hwheel(delta) {
            Ok(()) => (json!({"ok": true}), false),
            Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
        },
        SessionCommand::Relative { dx, dy } => match session.send_mouse_relative(dx, dy) {
            Ok(()) => (json!({"ok": true}), false),
            Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
        },
        SessionCommand::Key { vk, down } => match session.send_key(vk, down) {
            Ok(()) => (json!({"ok": true}), false),
            Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
        },
        SessionCommand::Syskey { vk, down } => match session.send_sys_key(vk, down) {
            Ok(()) => (json!({"ok": true}), false),
            Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
        },
        SessionCommand::Text { text } => match session.send_text_unicode(&text) {
            Ok(()) => (json!({"ok": true}), false),
            Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
        },
        SessionCommand::Gamepad {
            user_index,
            connected,
            reset,
            buttons,
            left_trigger,
            right_trigger,
            thumb_lx,
            thumb_ly,
            thumb_rx,
            thumb_ry,
        } => {
            let res = if connected == Some(false) {
                session.set_gamepad_connected(user_index, false)
            } else if reset {
                session.reset_gamepad(user_index)
            } else if connected == Some(true)
                && buttons == 0
                && left_trigger == 0
                && right_trigger == 0
                && thumb_lx == 0
                && thumb_ly == 0
                && thumb_rx == 0
                && thumb_ry == 0
            {
                session.set_gamepad_connected(user_index, true)
            } else {
                session.send_gamepad_state(
                    user_index,
                    GamepadState {
                        buttons,
                        left_trigger,
                        right_trigger,
                        thumb_lx,
                        thumb_ly,
                        thumb_rx,
                        thumb_ry,
                    },
                )
            };
            match res {
                Ok(()) => (json!({"ok": true}), false),
                Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
            }
        }
        SessionCommand::GamepadVibration { user_index } => {
            match session.gamepad_vibration(user_index) {
                Ok(v) => (
                    json!({
                        "ok": true,
                        "left_motor_speed": v.left_motor_speed,
                        "right_motor_speed": v.right_motor_speed,
                        "seq": v.seq,
                    }),
                    false,
                ),
                Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
            }
        }
        SessionCommand::Retarget { hwnd } => match parse_hwnd_value(&hwnd) {
            Ok(h) => match session.retarget_hwnd(h) {
                Ok(()) => (json!({"ok": true}), false),
                Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
            },
            Err(e) => (json!({"ok": false, "error": e}), false),
        },
        SessionCommand::ReleaseAll => match session.release_all() {
            Ok(()) => (json!({"ok": true}), false),
            Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
        },
        SessionCommand::Status => (json!({"ok": true, "status": session.status()}), false),
        SessionCommand::Detach => (json!({"ok": true, "event": "detached"}), true),
        SessionCommand::Quit => (json!({"ok": true, "event": "quit"}), true),
    }
}

fn run_session(target: &TargetArgs) -> ExitCode {
    let session = match VirtInputSession::attach(target.to_attach_config()) {
        Ok(s) => s,
        Err(e) => {
            emit_json(&json!({"ok": false, "error": e.to_string()}));
            return ExitCode::FAILURE;
        }
    };
    emit_json(&json!({
        "ok": true,
        "event": "attached",
        "status": session.status(),
    }));

    let reader = BufReader::new(std::io::stdin());
    for line in reader.lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<SessionCommand>(trimmed) {
            Ok(cmd) => {
                let (reply, should_exit) = handle_session_command(&session, cmd);
                emit_json(&reply);
                if should_exit {
                    break;
                }
            }
            Err(e) => {
                emit_json(&json!({"ok": false, "error": format!("invalid_json_command: {e}")}));
            }
        }
    }

    session.detach();
    ExitCode::SUCCESS
}

fn run_oneshot<F>(target: &TargetArgs, action: F) -> ExitCode
where
    F: FnOnce(&VirtInputSession) -> Result<Value, String>,
{
    let session = match VirtInputSession::attach(target.to_attach_config()) {
        Ok(s) => s,
        Err(e) => {
            emit_json(&json!({"ok": false, "error": e.to_string()}));
            return ExitCode::FAILURE;
        }
    };
    let result = action(&session);
    session.detach();
    match result {
        Ok(val) => {
            emit_json(&val);
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit_json(&json!({"ok": false, "error": e}));
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Status { target } => {
            run_oneshot(&target, |s| Ok(json!({"ok": true, "status": s.status()})))
        }
        Commands::Move {
            target,
            x,
            y,
            buttons_mask,
        } => run_oneshot(&target, |s| {
            s.send_mouse_move(x, y, buttons_mask)
                .map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Click {
            target,
            x,
            y,
            button,
        } => run_oneshot(&target, |s| {
            s.send_mouse_click(x, y, button.into())
                .map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Dblclick {
            target,
            x,
            y,
            button,
        } => run_oneshot(&target, |s| {
            s.send_mouse_double_click(x, y, button.into())
                .map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Drag {
            target,
            from_x,
            from_y,
            to_x,
            to_y,
            button,
        } => run_oneshot(&target, |s| {
            s.send_mouse_drag(from_x, from_y, to_x, to_y, button.into())
                .map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Text { target, text } => run_oneshot(&target, |s| {
            s.send_text_unicode(&text).map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Key {
            target,
            vk,
            action,
            sys,
        } => run_oneshot(&target, |s| {
            let send = |down: bool| {
                if sys {
                    s.send_sys_key(vk, down)
                } else {
                    s.send_key(vk, down)
                }
            };
            match action {
                KeyAction::Tap => {
                    send(true).map_err(|e| e.to_string())?;
                    send(false).map_err(|e| e.to_string())?;
                }
                KeyAction::Down => send(true).map_err(|e| e.to_string())?,
                KeyAction::Up => send(false).map_err(|e| e.to_string())?,
            }
            Ok(json!({"ok": true}))
        }),
        Commands::Wheel { target, delta } => run_oneshot(&target, |s| {
            s.send_wheel(delta).map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Hwheel { target, delta } => run_oneshot(&target, |s| {
            s.send_hwheel(delta).map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Relative { target, dx, dy } => run_oneshot(&target, |s| {
            s.send_mouse_relative(dx, dy).map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Gamepad {
            target,
            user,
            buttons,
            lt,
            rt,
            lx,
            ly,
            rx,
            ry,
            disconnect,
            reset,
        } => run_oneshot(&target, |s| {
            if disconnect {
                s.set_gamepad_connected(user, false)
                    .map_err(|e| e.to_string())?;
            } else if reset {
                s.reset_gamepad(user).map_err(|e| e.to_string())?;
            } else {
                s.send_gamepad_state(
                    user,
                    GamepadState {
                        buttons,
                        left_trigger: lt,
                        right_trigger: rt,
                        thumb_lx: lx,
                        thumb_ly: ly,
                        thumb_rx: rx,
                        thumb_ry: ry,
                    },
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(json!({"ok": true}))
        }),
        Commands::Session { target } => run_session(&target),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_decimal_handles_and_vks() {
        assert_eq!(parse_isize_flex("0x1234").unwrap(), 0x1234);
        assert_eq!(parse_isize_flex("4660").unwrap(), 0x1234);
        assert_eq!(parse_u16_flex("0x41").unwrap(), 65);
        assert_eq!(parse_u16_flex("65").unwrap(), 65);
        assert_eq!(parse_hwnd_value(&json!("0x2A")).unwrap(), 0x2A);
        assert_eq!(parse_hwnd_value(&json!(42)).unwrap(), 42);
    }

    #[test]
    fn parses_all_jsonl_session_commands() {
        let samples = [
            r#"{"cmd":"move","x":10,"y":20}"#,
            r#"{"cmd":"click","x":100,"y":200,"button":"right","modifiers":[17]}"#,
            r#"{"cmd":"dblclick","x":50,"y":60}"#,
            r#"{"cmd":"drag","from_x":0,"from_y":0,"to_x":100,"to_y":100}"#,
            r#"{"cmd":"button","x":10,"y":20,"button":"x1","down":true}"#,
            r#"{"cmd":"wheel","delta":1}"#,
            r#"{"cmd":"hwheel","delta":-2}"#,
            r#"{"cmd":"relative","dx":15,"dy":-10}"#,
            r#"{"cmd":"key","vk":65,"down":true}"#,
            r#"{"cmd":"syskey","vk":112,"down":true}"#,
            r#"{"cmd":"text","text":"こんにちは😀"}"#,
            r#"{"cmd":"gamepad","user_index":0,"buttons":4096,"left_trigger":255,"thumb_lx":16000}"#,
            r#"{"cmd":"gamepad_vibration","user_index":0}"#,
            r#"{"cmd":"retarget","hwnd":"0x1234"}"#,
            r#"{"cmd":"release_all"}"#,
            r#"{"cmd":"status"}"#,
            r#"{"cmd":"detach"}"#,
            r#"{"cmd":"quit"}"#,
        ];
        for raw in samples {
            let parsed: Result<SessionCommand, _> = serde_json::from_str(raw);
            assert!(parsed.is_ok(), "failed to parse JSONL command: {raw}");
        }
    }

    #[test]
    fn cli_parses_session_and_oneshot_subcommands() {
        let cli = Cli::try_parse_from([
            "virt-input-cli",
            "session",
            "--pid",
            "1234",
            "--hwnd",
            "0xABCD",
            "--policy",
            "target-only",
            "--timing",
            "instant",
            "--coord",
            "client",
            "--spoof-visibility",
        ])
        .expect("parse session args");
        match cli.command {
            Commands::Session { target } => {
                let cfg = target.to_attach_config();
                assert_eq!(cfg.pid, 1234);
                assert_eq!(cfg.hwnd, 0xABCD);
                assert_eq!(cfg.guard_policy, AntiCheatPolicy::TargetOnly);
                assert_eq!(cfg.timing, TimingProfile::Instant);
                assert_eq!(cfg.coord_space, CoordSpace::Client);
                assert!(cfg.spoof_window_visibility);
                assert!(cfg.route_child_windows);
            }
            _ => panic!("expected Session"),
        }
    }
}
