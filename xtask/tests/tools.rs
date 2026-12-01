//! Release verification subprocess timeout, reaping, and output-cap tests (INV-21).

use std::process::Command;
use std::time::Duration;

use crate::tools::{capture_check, tvc_non_interactive, tvc_non_interactive_json, wait_for_check};

#[test]
fn tvc_non_interactive_places_flag_before_subcommand_and_option_values() {
    let mut cmd = tvc_non_interactive(&["deploy", "create", "--config-file"]);
    cmd.arg("/tmp/descriptor.json");
    assert_eq!(cmd.get_program(), "tvc");
    assert!(cmd.get_args().eq([
        "--non-interactive",
        "deploy",
        "create",
        "--config-file",
        "/tmp/descriptor.json",
    ]));

    let mut json_cmd = tvc_non_interactive_json(&["deploy", "create", "--config-file"]);
    json_cmd.arg("/tmp/descriptor.json");
    assert_eq!(json_cmd.get_program(), "tvc");
    assert!(json_cmd.get_args().eq([
        "--non-interactive",
        "--message-format",
        "json",
        "deploy",
        "create",
        "--config-file",
        "/tmp/descriptor.json",
    ]));
}

#[test]
fn a_timed_out_release_check_is_killed_and_reaped() {
    let mut child = Command::new("sh")
        .args(["-c", "exec sleep 60"])
        .spawn()
        .unwrap();
    let error = wait_for_check(&mut child, Duration::from_millis(20)).unwrap_err();
    assert!(error.to_string().contains("release check timed out"));
    assert!(!child.try_wait().unwrap().unwrap().success());
}

#[test]
fn release_check_capture_rejects_excess_output() {
    let error =
        capture_check(Command::new("head").args(["-c", "4194305", "/dev/zero"])).unwrap_err();
    assert!(error
        .to_string()
        .contains("release check output exceeds 4 MiB"));
}
