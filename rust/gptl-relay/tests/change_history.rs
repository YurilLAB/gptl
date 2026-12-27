//! End-to-end checks for saved change histories and operator-facing output.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn command(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gptl-relay"));
    cmd.arg("--change-dir").arg(dir);
    cmd
}

fn run(dir: &Path, args: &[&str]) -> Output {
    let output = command(dir).args(args).output().unwrap();
    assert!(output.status.success(), "{args:?}: {output:?}");
    output
}

#[test]
fn old_history_retains_fractional_seconds_and_inclusive_utc_date_filters() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    run(dir, &["simulate", "network", "Résumé — fixture"]);
    let file = dir.join("changes.json");
    let mut history: Vec<Value> = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let mut next = history[0].clone();
    history[0]["timestamp"] = "2024-02-29T23:59:59.999999999Z".into();
    next["id"] = uuid::Uuid::new_v4().to_string().into();
    next["timestamp"] = "2024-03-01T00:00:00.120Z".into();
    history.push(next);
    let original = serde_json::to_vec(&history).unwrap();
    fs::write(&file, &original).unwrap();

    for subcommand in ["changes", "export-changes"] {
        let out = run(
            dir,
            &[subcommand, "--until", "2024-02-29", "--format", "json"],
        );
        let listed: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(listed, history[..1]);
        let out = run(
            dir,
            &[subcommand, "--since", "2024-03-01", "--format", "csv"],
        );
        let csv = String::from_utf8(out.stdout).unwrap();
        assert_eq!(csv.lines().count(), 2);
        assert!(csv.contains("2024-03-01T00:00:00.120+00:00"));
        assert!(csv.contains("Résumé — fixture"));
    }
    for args in [
        &["changes", "--until", "2024-02-30"][..],
        &["cleanup", "--older-than", "4294967295", "--dry-run"][..],
    ] {
        let out = command(dir).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
    }
    assert_eq!(fs::read(&file).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn history_commands_accept_an_early_exit_by_the_output_reader() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    let temp = tempfile::tempdir().unwrap();
    run(temp.path(), &["simulate", "network", "test"]);
    for args in [
        ["changes", "--format", "json"],
        ["changes", "--format", "list"],
        ["changes", "--format", "table"],
        ["changes", "--format", "csv"],
        ["export-changes", "--format", "json"],
    ] {
        let (reader, writer) = UnixStream::pair().unwrap();
        drop(reader);
        let output = command(temp.path())
            .args(args)
            .stdout(Stdio::from(OwnedFd::from(writer)))
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
    }
}
