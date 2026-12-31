//! Standalone CLI & JSONL session bridge for `virt-input-host`.
//!
//! Enables external scripts, bots, Python/Node runtimes, and QA harnesses to drive isolated
//! virtual input sessions via single-shot subcommands or persistent stdin/stdout JSONL.

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use virt_input_host::{
    AntiCheatPolicy, AttachConfig, CoordSpace, GamepadState, MouseButton, TimingProfile,
    VirtInputError, VirtInputSession,
};

const MAX_LINE_BYTES: usize = 1024 * 1024;
const ONESHOT_DRAIN_TIMEOUT: Duration = Duration::from_millis(200);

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
        /// Milliseconds to hold the key before detaching when `--action down` is used (use `session` for continuous holds).
        #[arg(long, default_value_t = 100)]
        hold_ms: u64,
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
        /// Milliseconds to hold the gamepad state before detaching (use `session` for continuous holds).
        #[arg(long, default_value_t = 100)]
        hold_ms: u64,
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

fn emit_json_to<W: Write>(out: &mut W, val: &Value) -> io::Result<()> {
    writeln!(out, "{val}")?;
    out.flush()
}

fn emit_json(val: &Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    emit_json_to(&mut out, val)
}

fn is_broken_pipe(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::BrokenPipe
}

fn unit_reply(res: Result<(), VirtInputError>) -> (Value, bool) {
    match res {
        Ok(()) => (json!({"ok": true}), false),
        Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
    }
}

fn handle_session_command(session: &VirtInputSession, cmd: SessionCommand) -> (Value, bool) {
    match cmd {
        SessionCommand::Move { x, y, buttons_mask } => {
            unit_reply(session.send_mouse_move(x, y, buttons_mask))
        }
        SessionCommand::Click {
            x,
            y,
            button,
            modifiers,
        } => unit_reply(if modifiers.is_empty() {
            session.send_mouse_click(x, y, button)
        } else {
            session.send_mouse_click_with_modifiers(x, y, button, &modifiers)
        }),
        SessionCommand::Dblclick { x, y, button } => {
            unit_reply(session.send_mouse_double_click(x, y, button))
        }
        SessionCommand::Drag {
            from_x,
            from_y,
            to_x,
            to_y,
            button,
        } => unit_reply(session.send_mouse_drag(from_x, from_y, to_x, to_y, button)),
        SessionCommand::Button { x, y, button, down } => {
            unit_reply(session.send_mouse_button(x, y, button, down))
        }
        SessionCommand::Wheel { delta } => unit_reply(session.send_wheel(delta)),
        SessionCommand::Hwheel { delta } => unit_reply(session.send_hwheel(delta)),
        SessionCommand::Relative { dx, dy } => unit_reply(session.send_mouse_relative(dx, dy)),
        SessionCommand::Key { vk, down } => unit_reply(session.send_key(vk, down)),
        SessionCommand::Syskey { vk, down } => unit_reply(session.send_sys_key(vk, down)),
        SessionCommand::Text { text } => unit_reply(session.send_text_unicode(&text)),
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
        } => unit_reply(if connected == Some(false) {
            session.set_gamepad_connected(user_index, false)
        } else if reset {
            session.reset_gamepad(user_index)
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
        }),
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
            Ok(h) => unit_reply(session.retarget_hwnd(h)),
            Err(e) => (json!({"ok": false, "error": e}), false),
        },
        SessionCommand::ReleaseAll => unit_reply(session.release_all()),
        SessionCommand::Status => (json!({"ok": true, "status": session.status()}), false),
        SessionCommand::Detach => {
            let _ = session.wait_ring_drained(ONESHOT_DRAIN_TIMEOUT);
            let _ = session.detach_now();
            (json!({"ok": true, "event": "detached"}), true)
        }
        SessionCommand::Quit => {
            let _ = session.wait_ring_drained(ONESHOT_DRAIN_TIMEOUT);
            let _ = session.detach_now();
            (json!({"ok": true, "event": "quit"}), true)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReadLineStatus {
    Eof,
    Line,
    TooLong,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<ReadLineStatus> {
    buf.clear();
    let n = reader
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(ReadLineStatus::Eof);
    }
    if buf.len() > max_bytes {
        if !buf.ends_with(b"\n") {
            loop {
                match reader.fill_buf() {
                    Ok([]) => break,
                    Ok(available) => {
                        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                            reader.consume(pos + 1);
                            break;
                        }
                        let len = available.len();
                        reader.consume(len);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        buf.clear();
        return Ok(ReadLineStatus::TooLong);
    }
    Ok(ReadLineStatus::Line)
}

fn run_session_loop<R: BufRead, W: Write, F>(
    reader: &mut R,
    writer: &mut W,
    max_line_bytes: usize,
    mut dispatch: F,
) -> ExitCode
where
    F: FnMut(SessionCommand) -> (Value, bool),
{
    let mut buf = Vec::new();
    loop {
        match read_bounded_line(reader, &mut buf, max_line_bytes) {
            Ok(ReadLineStatus::Eof) => return ExitCode::SUCCESS,
            Ok(ReadLineStatus::TooLong) => {
                let err = json!({
                    "ok": false,
                    "error": format!("line_too_long: exceeds {max_line_bytes} bytes"),
                });
                match emit_json_to(writer, &err) {
                    Ok(()) => {}
                    Err(e) if is_broken_pipe(&e) => return ExitCode::SUCCESS,
                    Err(_) => return ExitCode::FAILURE,
                }
            }
            Ok(ReadLineStatus::Line) => {
                let line = match std::str::from_utf8(&buf) {
                    Ok(s) => s,
                    Err(e) => {
                        let err = json!({
                            "ok": false,
                            "error": format!("invalid_utf8_line: {e}"),
                        });
                        match emit_json_to(writer, &err) {
                            Ok(()) => continue,
                            Err(w) if is_broken_pipe(&w) => return ExitCode::SUCCESS,
                            Err(_) => return ExitCode::FAILURE,
                        }
                    }
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<SessionCommand>(trimmed) {
                    Ok(cmd) => {
                        let (reply, should_exit) = dispatch(cmd);
                        match emit_json_to(writer, &reply) {
                            Ok(()) => {}
                            Err(e) if is_broken_pipe(&e) => return ExitCode::SUCCESS,
                            Err(_) => return ExitCode::FAILURE,
                        }
                        if should_exit {
                            return ExitCode::SUCCESS;
                        }
                    }
                    Err(e) => {
                        let err = json!({
                            "ok": false,
                            "error": format!("invalid_json_command: {e}"),
                        });
                        match emit_json_to(writer, &err) {
                            Ok(()) => {}
                            Err(w) if is_broken_pipe(&w) => return ExitCode::SUCCESS,
                            Err(_) => return ExitCode::FAILURE,
                        }
                    }
                }
            }
            Err(e) => {
                let _ = emit_json_to(
                    writer,
                    &json!({"ok": false, "error": format!("stdin_io_error: {e}")}),
                );
                return ExitCode::FAILURE;
            }
        }
    }
}

fn run_session(target: &TargetArgs) -> ExitCode {
    let session = match VirtInputSession::attach(target.to_attach_config()) {
        Ok(s) => s,
        Err(e) => {
            let _ = emit_json(&json!({"ok": false, "error": e.to_string()}));
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = emit_json(&json!({
        "ok": true,
        "event": "attached",
        "status": session.status(),
    })) {
        session.detach();
        return if is_broken_pipe(&e) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let mut reader = BufReader::new(io::stdin().lock());
    let mut writer = io::stdout().lock();
    let code = run_session_loop(&mut reader, &mut writer, MAX_LINE_BYTES, |cmd| {
        handle_session_command(&session, cmd)
    });
    let _ = session.wait_ring_drained(ONESHOT_DRAIN_TIMEOUT);
    session.detach();
    code
}

fn run_oneshot<F>(target: &TargetArgs, drain_ring: bool, action: F) -> ExitCode
where
    F: FnOnce(&VirtInputSession) -> Result<Value, String>,
{
    let session = match VirtInputSession::attach(target.to_attach_config()) {
        Ok(s) => s,
        Err(e) => {
            let _ = emit_json(&json!({"ok": false, "error": e.to_string()}));
            return ExitCode::FAILURE;
        }
    };
    let result = action(&session);
    if drain_ring && result.is_ok() {
        let _ = session.wait_ring_drained(ONESHOT_DRAIN_TIMEOUT);
    }
    session.detach();
    match result {
        Ok(val) => {
            let _ = emit_json(&val);
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = emit_json(&json!({"ok": false, "error": e}));
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Status { target } => run_oneshot(&target, false, |s| {
            Ok(json!({"ok": true, "status": s.status()}))
        }),
        Commands::Move {
            target,
            x,
            y,
            buttons_mask,
        } => run_oneshot(&target, true, |s| {
            s.send_mouse_move(x, y, buttons_mask)
                .map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Click {
            target,
            x,
            y,
            button,
        } => run_oneshot(&target, true, |s| {
            s.send_mouse_click(x, y, button.into())
                .map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Dblclick {
            target,
            x,
            y,
            button,
        } => run_oneshot(&target, true, |s| {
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
        } => run_oneshot(&target, true, |s| {
            s.send_mouse_drag(from_x, from_y, to_x, to_y, button.into())
                .map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Text { target, text } => run_oneshot(&target, true, |s| {
            s.send_text_unicode(&text).map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Key {
            target,
            vk,
            action,
            sys,
            hold_ms,
        } => run_oneshot(&target, true, |s| {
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
                KeyAction::Down => {
                    send(true).map_err(|e| e.to_string())?;
                    if hold_ms > 0 {
                        std::thread::sleep(Duration::from_millis(hold_ms));
                    }
                }
                KeyAction::Up => send(false).map_err(|e| e.to_string())?,
            }
            Ok(json!({"ok": true}))
        }),
        Commands::Wheel { target, delta } => run_oneshot(&target, true, |s| {
            s.send_wheel(delta).map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Hwheel { target, delta } => run_oneshot(&target, true, |s| {
            s.send_hwheel(delta).map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }),
        Commands::Relative { target, dx, dy } => run_oneshot(&target, true, |s| {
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
            hold_ms,
        } => run_oneshot(&target, false, |s| {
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
            if hold_ms > 0 {
                std::thread::sleep(Duration::from_millis(hold_ms));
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

        let gp_cli = Cli::try_parse_from([
            "virt-input-cli",
            "gamepad",
            "--pid",
            "1234",
            "--hwnd",
            "0x10",
            "--buttons",
            "0x1000",
            "--hold-ms",
            "250",
        ])
        .expect("parse gamepad args");
        match gp_cli.command {
            Commands::Gamepad {
                buttons, hold_ms, ..
            } => {
                assert_eq!(buttons, 0x1000);
                assert_eq!(hold_ms, 250);
            }
            _ => panic!("expected Gamepad"),
        }

        // Contradictory/dead one-shot gamepad flags must remain removed (still supported in `session`).
        assert!(
            Cli::try_parse_from([
                "virt-input-cli",
                "gamepad",
                "--pid",
                "1234",
                "--hwnd",
                "0x10",
                "--reset",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "virt-input-cli",
                "gamepad",
                "--pid",
                "1234",
                "--hwnd",
                "0x10",
                "--disconnect",
            ])
            .is_err()
        );

        let key_cli = Cli::try_parse_from([
            "virt-input-cli",
            "key",
            "--pid",
            "1234",
            "--hwnd",
            "0x10",
            "--vk",
            "0x57",
            "--action",
            "down",
        ])
        .expect("parse key args");
        match key_cli.command {
            Commands::Key { hold_ms, .. } => assert_eq!(hold_ms, 100),
            _ => panic!("expected Key"),
        }
    }

    #[test]
    fn session_loop_reports_invalid_json_invalid_utf8_and_oversized_lines() {
        let mut input = Vec::new();
        input.extend_from_slice(b"{not valid json\n");
        input.extend_from_slice(&[0x82, 0xA0, b'\n']); // Shift-JIS bytes (invalid UTF-8)
        input.extend_from_slice(&[b'x'; 80]);
        input.push(b'\n');
        input.extend_from_slice(br#"{"cmd":"quit"}"#);
        input.push(b'\n');

        let mut reader = BufReader::new(io::Cursor::new(input));
        let mut out = Vec::new();
        let code = run_session_loop(&mut reader, &mut out, 64, |cmd| match cmd {
            SessionCommand::Quit => (json!({"ok": true, "event": "quit"}), true),
            other => panic!("unexpected command: {other:?}"),
        });
        assert_eq!(code, ExitCode::SUCCESS);

        let lines: Vec<Value> = String::from_utf8(out)
            .expect("utf8 output")
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json reply"))
            .collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["ok"], Value::Bool(false));
        assert!(
            lines[0]["error"]
                .as_str()
                .unwrap()
                .contains("invalid_json_command")
        );
        assert_eq!(lines[1]["ok"], Value::Bool(false));
        assert!(
            lines[1]["error"]
                .as_str()
                .unwrap()
                .contains("invalid_utf8_line")
        );
        assert_eq!(lines[2]["ok"], Value::Bool(false));
        assert!(
            lines[2]["error"]
                .as_str()
                .unwrap()
                .contains("line_too_long")
        );
        assert_eq!(lines[3]["ok"], Value::Bool(true));
        assert_eq!(lines[3]["event"], Value::String("quit".to_string()));
    }

    #[test]
    fn session_loop_handles_stdin_io_error_and_stdout_broken_pipe() {
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("simulated stdin failure"))
            }
        }
        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut bad_reader = BufReader::new(FailingReader);
        let mut out = Vec::new();
        let code = run_session_loop(&mut bad_reader, &mut out, 64, |_| {
            (json!({"ok": true}), false)
        });
        assert_eq!(code, ExitCode::FAILURE);
        let reply: Value = serde_json::from_slice(&out).expect("error json");
        assert_eq!(reply["ok"], Value::Bool(false));
        assert!(reply["error"].as_str().unwrap().contains("stdin_io_error"));

        let mut ok_reader = BufReader::new(io::Cursor::new(&b"{\"cmd\":\"status\"}\n"[..]));
        let mut broken = BrokenPipeWriter;
        let code = run_session_loop(&mut ok_reader, &mut broken, 64, |_| {
            (json!({"ok": true}), false)
        });
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[test]
    fn read_bounded_line_handles_exact_limit_crlf_and_eof_without_newline() {
        // 1. Exact max_bytes including '\n' (max_bytes - 1 payload + '\n') is accepted.
        // 2. Exact max_bytes payload + '\n' (max_bytes + 1 bytes total) returns TooLong WITHOUT
        //    consuming the following valid line.
        // 3. CRLF ("\r\n") and final line at EOF without trailing '\n' are both returned cleanly.
        let max_bytes = 24usize;
        let mut stream = Vec::new();
        // 23 bytes payload + '\n' == 24 bytes (at limit)
        stream.extend_from_slice(&[b'a'; 23]);
        stream.push(b'\n');
        // 24 bytes payload + '\n' == 25 bytes (1 over limit, ends with '\n')
        stream.extend_from_slice(&[b'b'; 24]);
        stream.push(b'\n');
        // Immediately following CRLF command must NOT be discarded
        stream.extend_from_slice(b"{\"cmd\":\"status\"}\r\n");
        // Final command at EOF with no trailing '\n'
        stream.extend_from_slice(b"{\"cmd\":\"quit\"}");

        let mut reader = BufReader::new(io::Cursor::new(stream));
        let mut buf = Vec::new();

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, max_bytes).unwrap(),
            ReadLineStatus::Line
        );
        assert_eq!(buf.len(), 24);
        assert!(buf.ends_with(b"\n"));

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, max_bytes).unwrap(),
            ReadLineStatus::TooLong
        );
        assert!(buf.is_empty());

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, max_bytes).unwrap(),
            ReadLineStatus::Line
        );
        assert_eq!(buf, b"{\"cmd\":\"status\"}\r\n");

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, max_bytes).unwrap(),
            ReadLineStatus::Line
        );
        assert_eq!(buf, b"{\"cmd\":\"quit\"}");

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, max_bytes).unwrap(),
            ReadLineStatus::Eof
        );

        // End-to-end through `run_session_loop`: exact-limit overflow (payload == max_bytes + '\n'),
        // followed by CRLF status command and EOF-without-newline final command.
        let mut loop_input = Vec::new();
        loop_input.extend_from_slice(&[b'x'; 24]);
        loop_input.push(b'\n');
        loop_input.extend_from_slice(b"{\"cmd\":\"status\"}\r\n");
        loop_input.extend_from_slice(b"{\"cmd\":\"release_all\"}");

        let mut loop_reader = BufReader::new(io::Cursor::new(loop_input));
        let mut out = Vec::new();
        let mut seen = Vec::new();
        let code = run_session_loop(&mut loop_reader, &mut out, max_bytes, |cmd| match cmd {
            SessionCommand::Status => {
                seen.push("status");
                (json!({"ok": true, "kind": "status"}), false)
            }
            SessionCommand::ReleaseAll => {
                seen.push("release_all");
                (json!({"ok": true, "kind": "release_all"}), false)
            }
            other => panic!("unexpected command: {other:?}"),
        });
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(seen, vec!["status", "release_all"]);

        let replies: Vec<Value> = String::from_utf8(out)
            .expect("utf8 output")
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json reply"))
            .collect();
        assert_eq!(replies.len(), 3);
        assert_eq!(replies[0]["ok"], Value::Bool(false));
        assert!(
            replies[0]["error"]
                .as_str()
                .unwrap()
                .contains("line_too_long")
        );
        assert_eq!(replies[1]["kind"], Value::String("status".to_string()));
        assert_eq!(replies[2]["kind"], Value::String("release_all".to_string()));
    }
}
