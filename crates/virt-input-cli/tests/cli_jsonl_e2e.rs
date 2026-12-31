//! Real-process hidden-window E2E tests for `virt-input-cli` (JSONL `session` and one-shot modes).
//!
//! Spawns a strictly hidden off-screen Win32 target window (`CREATE_NO_WINDOW`, no `WS_VISIBLE`)
//! and drives it through real `virt-input-cli.exe` child processes.

#![cfg(windows)]

#[path = "../../virt-input-capi/tests/common/mod.rs"]
mod common;

use common::{
    CREATE_NO_WINDOW, ChildGuard, TargetProcess, find_matching_hook_dll, run_hidden_child_loop,
};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use virt_input_host::protocol::HOOK_MASK_XINPUT;

const CHILD_ENV_KEY: &str = "VIRT_INPUT_CLI_E2E_CHILD";

#[test]
fn hidden_cli_target_child() {
    if std::env::var(CHILD_ENV_KEY).as_deref() == Ok("1") {
        run_hidden_child_loop(
            "VirtInputCliE2EWnd",
            "VirtInputCliE2ETarget",
            -21_000,
            -21_000,
        );
    }
}

#[test]
fn cli_jsonl_session_e2e_click_unicode_gamepad_status_and_quit() {
    let mut target = TargetProcess::spawn("hidden_cli_target_child", CHILD_ENV_KEY);

    let dll_path = find_matching_hook_dll();
    let cli_bin = env!("CARGO_BIN_EXE_virt-input-cli");
    let mut cli_child = Command::new(cli_bin)
        .args([
            "session",
            "--pid",
            &target.pid.to_string(),
            "--hwnd",
            &target.hwnd.to_string(),
            "--dll",
            dll_path.to_str().expect("utf8 dll path"),
            "--policy",
            "target-only",
            "--timing",
            "desktop-ui",
            "--coord",
            "client",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn virt-input-cli session");

    let cli_stdout = cli_child.stdout.take().expect("cli stdout");
    let mut cli_reader = BufReader::new(cli_stdout);
    let mut cli_guard = ChildGuard { child: cli_child };

    let mut read_cli_json = || -> Value {
        let mut line = String::new();
        let n = cli_reader.read_line(&mut line).expect("read cli line");
        assert!(n > 0, "unexpected EOF from virt-input-cli");
        serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("invalid JSON '{line}': {e}"))
    };

    let attached = read_cli_json();
    assert_eq!(
        attached["ok"],
        Value::Bool(true),
        "attach reply: {attached}"
    );
    assert_eq!(attached["event"], Value::String("attached".to_string()));

    let send_cli = |guard: &mut ChildGuard, payload: &str| {
        let stdin = guard.child.stdin.as_mut().expect("cli stdin");
        writeln!(stdin, "{payload}").expect("write cli stdin");
        stdin.flush().expect("flush cli stdin");
    };

    // 1. Click
    send_cli(
        &mut cli_guard,
        r#"{"cmd":"click","x":140,"y":95,"button":"left"}"#,
    );
    let click_reply = read_cli_json();
    assert_eq!(click_reply["ok"], Value::Bool(true), "click: {click_reply}");

    // 2. Japanese + emoji Unicode text
    let sample_text = "CLI日本語😀";
    send_cli(
        &mut cli_guard,
        &format!(r#"{{"cmd":"text","text":"{sample_text}"}}"#),
    );
    let text_reply = read_cli_json();
    assert_eq!(text_reply["ok"], Value::Bool(true), "text: {text_reply}");

    // 3. Load XInput inside target, wait for HOOK_MASK_XINPUT via JSONL status, then send gamepad!
    target.send("LOAD_XINPUT");

    assert!(
        target
            .wait_for(Duration::from_secs(3), |l| l == "RESP XINPUT_LOAD ok=1")
            .is_some(),
        "target failed to load XInput; observed={:?}",
        target.observed
    );
    assert!(
        target
            .wait_for(Duration::from_secs(3), |l| {
                l == "EVT LBUTTONDOWN cx=140 cy=95"
            })
            .is_some(),
        "target missed CLI click; observed={:?}",
        target.observed
    );

    let received_text = target.wait_for_text(sample_text, Duration::from_secs(3));
    assert_eq!(
        received_text, sample_text,
        "CLI Unicode text mismatch; observed={:?}",
        target.observed
    );

    // Poll JSONL status until HOOK_MASK_XINPUT is active
    let x_deadline = Instant::now() + Duration::from_secs(3);
    let mut xinput_hooked = false;
    while Instant::now() < x_deadline {
        send_cli(&mut cli_guard, r#"{"cmd":"status"}"#);
        let st_reply = read_cli_json();
        assert_eq!(st_reply["ok"], Value::Bool(true));
        let mask = st_reply["status"]["hooks_installed_mask"]
            .as_u64()
            .unwrap_or(0) as u32;
        if (mask & HOOK_MASK_XINPUT) != 0 {
            xinput_hooked = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(xinput_hooked, "HOOK_MASK_XINPUT not reported by CLI status");

    send_cli(
        &mut cli_guard,
        r#"{"cmd":"gamepad","user_index":0,"buttons":4096,"left_trigger":100,"right_trigger":200,"thumb_lx":12345,"thumb_ly":-12345,"thumb_rx":500,"thumb_ry":-500}"#,
    );
    let gp_reply = read_cli_json();
    assert_eq!(gp_reply["ok"], Value::Bool(true), "gamepad: {gp_reply}");

    target.send("QUERY_XINPUT 0");
    let x_resp = target
        .wait_for(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT user=0 ")
        })
        .unwrap_or_else(|| panic!("missing RESP XINPUT; observed={:?}", target.observed));
    assert!(
        x_resp.contains("rc=0 btns=0x1000 lt=100 rt=200 lx=12345 ly=-12345 rx=500 ry=-500"),
        "unexpected XInput state via CLI: {x_resp}"
    );

    // 4. Verify `{"cmd":"gamepad","connected":true,"buttons":0}` releases held buttons!
    send_cli(
        &mut cli_guard,
        r#"{"cmd":"gamepad","user_index":0,"connected":true,"buttons":0}"#,
    );
    let gp_release_reply = read_cli_json();
    assert_eq!(
        gp_release_reply["ok"],
        Value::Bool(true),
        "gamepad release: {gp_release_reply}"
    );
    target.observed.clear();
    target.send("QUERY_XINPUT 0");
    let x_resp2 = target
        .wait_for(Duration::from_secs(3), |l| {
            l.starts_with("RESP XINPUT user=0 ")
        })
        .unwrap_or_else(|| {
            panic!(
                "missing release RESP XINPUT; observed={:?}",
                target.observed
            )
        });
    assert!(
        x_resp2.contains("rc=0 btns=0x0000 lt=0 rt=0 lx=0 ly=0 rx=0 ry=0"),
        "gamepad buttons stayed stuck after connected:true + buttons:0: {x_resp2}"
    );

    // 5. Verify error replies on invalid JSON, invalid UTF-8 (Shift-JIS), and >1 MiB line
    send_cli(&mut cli_guard, "{broken json");
    let bad_json = read_cli_json();
    assert_eq!(bad_json["ok"], Value::Bool(false), "bad_json: {bad_json}");
    assert!(
        bad_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("invalid_json_command")
    );

    {
        let stdin = cli_guard.child.stdin.as_mut().expect("cli stdin");
        stdin
            .write_all(&[0x82, 0xA0, b'\n'])
            .expect("write invalid utf8");
        stdin.flush().expect("flush invalid utf8");
    }
    let bad_utf8 = read_cli_json();
    assert_eq!(bad_utf8["ok"], Value::Bool(false), "bad_utf8: {bad_utf8}");
    assert!(
        bad_utf8["error"]
            .as_str()
            .unwrap_or("")
            .contains("invalid_utf8_line")
    );

    {
        let stdin = cli_guard.child.stdin.as_mut().expect("cli stdin");
        let mut oversized = vec![b'a'; 1_048_600];
        oversized.push(b'\n');
        stdin.write_all(&oversized).expect("write oversized line");
        stdin.flush().expect("flush oversized line");
    }
    let too_long = read_cli_json();
    assert_eq!(too_long["ok"], Value::Bool(false), "too_long: {too_long}");
    assert!(
        too_long["error"]
            .as_str()
            .unwrap_or("")
            .contains("line_too_long")
    );

    // 6. Quit cleanly (proving session survived all malformed lines)
    send_cli(&mut cli_guard, r#"{"cmd":"quit"}"#);
    let quit_reply = read_cli_json();
    assert_eq!(quit_reply["ok"], Value::Bool(true), "quit: {quit_reply}");

    let status = cli_guard.child.wait().expect("wait cli exit");
    assert!(status.success(), "virt-input-cli exited with {status}");

    let t_status = target.wait_exit();
    assert!(t_status.success(), "target exited with {t_status}");
}

#[test]
fn cli_oneshot_click_e2e() {
    let mut target = TargetProcess::spawn("hidden_cli_target_child", CHILD_ENV_KEY);
    let dll_path = find_matching_hook_dll();
    let cli_bin = env!("CARGO_BIN_EXE_virt-input-cli");

    let output = Command::new(cli_bin)
        .args([
            "click",
            "--pid",
            &target.pid.to_string(),
            "--hwnd",
            &target.hwnd.to_string(),
            "--dll",
            dll_path.to_str().expect("utf8 dll path"),
            "--policy",
            "target-only",
            "--timing",
            "instant",
            "--coord",
            "client",
            "--x",
            "210",
            "--y",
            "135",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .expect("run virt-input-cli click");

    assert!(
        output.status.success(),
        "oneshot click failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let reply: Value = serde_json::from_slice(&output.stdout).expect("oneshot click reply JSON");
    assert_eq!(reply["ok"], Value::Bool(true), "reply: {reply}");

    assert!(
        target
            .wait_for(Duration::from_secs(3), |l| {
                l == "EVT LBUTTONDOWN cx=210 cy=135"
            })
            .is_some(),
        "target missed oneshot click; observed={:?}",
        target.observed
    );

    // 2nd consecutive one-shot on the SAME PID (single-event `text "Z"` with `--timing instant`):
    // verifies `wait_ring_drained` does not exit immediately due to cumulative `dll_events_processed`.
    let output2 = Command::new(cli_bin)
        .args([
            "text",
            "--pid",
            &target.pid.to_string(),
            "--hwnd",
            &target.hwnd.to_string(),
            "--dll",
            dll_path.to_str().expect("utf8 dll path"),
            "--policy",
            "target-only",
            "--timing",
            "instant",
            "Z",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .expect("run 2nd virt-input-cli text");

    assert!(
        output2.status.success(),
        "2nd oneshot text failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output2.stdout),
        String::from_utf8_lossy(&output2.stderr)
    );
    let reply2: Value =
        serde_json::from_slice(&output2.stdout).expect("2nd oneshot text reply JSON");
    assert_eq!(reply2["ok"], Value::Bool(true), "reply2: {reply2}");

    let received = target.wait_for_text("Z", Duration::from_secs(3));
    assert_eq!(
        received, "Z",
        "target missed 2nd consecutive oneshot text; observed={:?}",
        target.observed
    );

    let t_status = target.wait_exit();
    assert!(t_status.success(), "target exited with {t_status}");
}

#[test]
fn cli_jsonl_session_piped_batch_drains_before_quit_and_eof() {
    let mut target = TargetProcess::spawn("hidden_cli_target_child", CHILD_ENV_KEY);
    let dll_path = find_matching_hook_dll();
    let cli_bin = env!("CARGO_BIN_EXE_virt-input-cli");
    let pid = target.pid.to_string();
    let hwnd = target.hwnd.to_string();
    let dll = dll_path.to_str().expect("utf8 dll path");

    let run_piped = |stdin_payload: &str| -> Vec<Value> {
        let mut child = Command::new(cli_bin)
            .args([
                "session",
                "--pid",
                &pid,
                "--hwnd",
                &hwnd,
                "--dll",
                dll,
                "--policy",
                "target-only",
                "--timing",
                "instant",
                "--coord",
                "client",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn virt-input-cli session");
        {
            let mut stdin = child.stdin.take().expect("cli stdin");
            stdin
                .write_all(stdin_payload.as_bytes())
                .expect("write piped JSONL batch");
        }
        let output = child.wait_with_output().expect("wait virt-input-cli");
        assert!(
            output.status.success(),
            "piped session failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        stdout
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad JSON '{l}': {e}")))
            .collect()
    };

    // 1. Piped `text` + `quit` under `--timing instant` drains before flipping `active = 0`.
    let replies1 = run_piped(concat!(
        r#"{"cmd":"text","text":"PIPE1"}"#,
        "\n",
        r#"{"cmd":"quit"}"#,
        "\n",
    ));
    assert_eq!(replies1.len(), 3, "replies1: {replies1:?}");
    assert_eq!(replies1[0]["event"], Value::String("attached".to_string()));
    assert_eq!(replies1[1]["ok"], Value::Bool(true));
    assert_eq!(replies1[2]["event"], Value::String("quit".to_string()));
    assert_eq!(
        target.wait_for_text("PIPE1", Duration::from_secs(3)),
        "PIPE1",
        "piped text+quit missed chars; observed={:?}",
        target.observed
    );

    // 2. Piped `text` + `detach` under `--timing instant` drains before flipping `active = 0`.
    target.observed.clear();
    let replies2 = run_piped(concat!(
        r#"{"cmd":"text","text":"PIPE2"}"#,
        "\n",
        r#"{"cmd":"detach"}"#,
        "\n",
    ));
    assert_eq!(replies2.len(), 3, "replies2: {replies2:?}");
    assert_eq!(replies2[1]["ok"], Value::Bool(true));
    assert_eq!(replies2[2]["event"], Value::String("detached".to_string()));
    assert_eq!(
        target.wait_for_text("PIPE2", Duration::from_secs(3)),
        "PIPE2",
        "piped text+detach missed chars; observed={:?}",
        target.observed
    );

    // 3. Piped `text` + immediate stdin EOF under `--timing instant` drains before detach.
    target.observed.clear();
    let replies3 = run_piped(concat!(r#"{"cmd":"text","text":"PIPE3"}"#, "\n"));
    assert_eq!(replies3.len(), 2, "replies3: {replies3:?}");
    assert_eq!(replies3[1]["ok"], Value::Bool(true));
    assert_eq!(
        target.wait_for_text("PIPE3", Duration::from_secs(3)),
        "PIPE3",
        "piped text+EOF missed chars; observed={:?}",
        target.observed
    );

    let t_status = target.wait_exit();
    assert!(t_status.success(), "target exited with {t_status}");
}
