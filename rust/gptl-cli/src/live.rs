//! What the live transport does, as opposed to what is configured.
//!
//! `gptl-client` and `gptl-node` do not read the configuration that this tool
//! manages, so a setting that is on says nothing about the traffic. Keep these
//! lists in step with "Implementation status" in the README.

/// Shown wherever settings are listed.
pub const SETTINGS_NOTE: &str =
    "These settings are saved, but gptl-client and gptl-node do not use them yet.";

/// In effect on every connection.
pub const ALWAYS: &[&str] = &[
    "Authenticated handshake and layered encryption, one layer per relay",
    "Fixed 512-byte cells",
    "Padding cells at random intervals, from the client to the first relay",
    "Relay exit policy: private addresses and SMTP ports are refused by default",
    "Relay limits on connections, circuits, streams and their duration",
];

/// Only in effect when `gptl-client` is started with the option.
pub const WITH_OPTION: &[(&str, &str)] = &[
    (
        "--hops 2",
        "two relays; with the default of one, that relay sees both ends",
    ),
    ("--guards <PATH>", "persistent entry guards"),
    ("--pool-size <N>", "circuits built in advance"),
    (
        "--authority-key <HEX>",
        "accept only a signed relay directory",
    ),
];
