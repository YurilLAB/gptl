//! UTC timestamps for persisted changes and signed audit data.
//!
//! The audit chain hashes compact JSON, including the precise spelling of
//! timestamps. Preserve the original 0, 3, 6 or 9 fractional digits, even
//! when the last digit is zero. CSV exports use an explicit UTC offset.

use serde::{Deserializer, Serializer};
use time::{OffsetDateTime, UtcOffset};

fn as_utc(value: OffsetDateTime) -> Option<OffsetDateTime> {
    value
        .checked_to_offset(UtcOffset::UTC)
        .filter(|t| (0..=9999).contains(&t.year()))
}

pub(crate) fn render(value: OffsetDateTime, suffix: &str) -> Option<String> {
    let t = as_utc(value)?;
    let fraction = match t.nanosecond() {
        0 => String::new(),
        n if n.is_multiple_of(1_000_000) => format!(".{:03}", t.millisecond()),
        n if n.is_multiple_of(1_000) => format!(".{:06}", t.microsecond()),
        n => format!(".{n:09}"),
    };
    Some(format!(
        "{}T{:02}:{:02}:{:02}{fraction}{suffix}",
        t.date(),
        t.hour(),
        t.minute(),
        t.second()
    ))
}

/// Serialize an RFC 3339 timestamp using GPTL's canonical UTC spelling.
pub fn serialize<S: Serializer>(value: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error> {
    let timestamp = render(*value, "Z")
        .ok_or_else(|| serde::ser::Error::custom("timestamp outside RFC 3339 UTC range"))?;
    serializer.serialize_str(&timestamp)
}

/// Read an RFC 3339 timestamp and normalize it to UTC.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<OffsetDateTime, D::Error> {
    as_utc(time::serde::rfc3339::deserialize(deserializer)?)
        .ok_or_else(|| serde::de::Error::custom("timestamp outside RFC 3339 UTC range"))
}
