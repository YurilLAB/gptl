//! `gptl status` must not present settings as protections.

use std::process::Command;

/// Run `gptl` on a configuration file that does not exist, so on the defaults.
fn gptl(args: &[&str]) -> String {
    let config = std::env::temp_dir()
        .join(format!("gptl-status-test-{}", std::process::id()))
        .join("config.toml");
    let output = Command::new(env!("CARGO_BIN_EXE_gptl"))
        .env("NO_COLOR", "1")
        .arg("--config")
        .arg(config)
        .args(args)
        .output()
        .expect("run gptl");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

#[test]
fn settings_are_not_reported_as_active() {
    for args in [
        &["status"][..],
        &["security", "status"],
        &["security", "audit"],
        &["config", "show"],
    ] {
        let output = gptl(args);
        assert!(
            output.contains("gptl-client and gptl-node do not use them yet"),
            "{args:?} must say that the settings have no effect:\n{output}"
        );
        assert!(
            !output.to_lowercase().contains("protections active"),
            "{args:?} must not call settings active protections:\n{output}"
        );
    }
}

#[test]
fn status_separates_what_is_in_effect_from_what_is_configured() {
    let output = gptl(&["status"]);
    let in_effect = output.find("In effect on every connection").unwrap();
    let configured = output.find("Configured").unwrap();
    assert!(in_effect < configured);
    // Every setting belongs to the second part.
    for setting in ["traffic_shaping", "bgp_protection", "sybil_defense"] {
        assert!(output.find(setting).unwrap() > configured, "{setting}");
    }
}
