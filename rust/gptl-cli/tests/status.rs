//! `gptl status` must not present settings as protections.

use std::process::Command;

/// Run `gptl` on a configuration file that does not exist, so on the defaults.
fn gptl(args: &[&str]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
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

#[test]
fn invalid_rates_are_reported_and_can_be_repaired_without_resetting_settings() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_gptl"))
            .env("NO_COLOR", "1")
            .arg("--config")
            .arg(&config)
            .args(args)
            .output()
            .unwrap()
    };
    let original = "[core]\ntarget_rate = nan\nmax_jitter_ms = 61\n";
    std::fs::write(&config, original).unwrap();
    let audit = run(&["security", "audit"]);
    assert!(audit.status.success(), "{audit:?}");
    let report = String::from_utf8(audit.stdout).unwrap();
    assert!(report.contains("core.target_rate"), "{report}");
    assert!(!report.contains("no issues found"));

    for value in ["NaN", "inf", "0", "9.99", "1000.1", "invalid"] {
        let result = run(&["config", "set", "core.target_rate", value]);
        assert!(!result.status.success(), "{value} was accepted");
        assert!(String::from_utf8_lossy(&result.stderr).contains("core.target_rate"));
        assert_eq!(std::fs::read_to_string(&config).unwrap(), original);
    }
    for rate in ["10", "1000", "100"] {
        let result = run(&["config", "set", "core.target_rate", rate]);
        assert!(result.status.success(), "{result:?}");
        let loaded = run(&["config", "show", "--format", "json"]);
        let result: serde_json::Value = serde_json::from_slice(&loaded.stdout).unwrap();
        assert_eq!(result["core"]["target_rate"], rate.parse::<f64>().unwrap());
        assert_eq!(result["core"]["max_jitter_ms"], 61);
    }
    let audit = run(&["security", "audit"]);
    assert!(String::from_utf8_lossy(&audit.stdout).contains("no issues found"));
}
