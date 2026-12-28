//! Shared limits on data sent to and received from optional external providers.
use std::net::IpAddr;

// Send only ordinary public unicast addresses to external providers.
// Apply a stricter rule than the exit policy for protocol/transition space.
pub(crate) fn may_disclose(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if gptl_transport::relay_node::is_private_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !matches!(v4.octets(), [192, 0, 0, _] | [192, 88, 99, _]),
        IpAddr::V6(v6) => {
            let [high, next, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&high) && !(high == 0x2001 && next < 0x200) && high != 0x2002
        }
    }
}

pub(crate) fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .timeout(std::time::Duration::from_secs(10))
}

// Keep HTTP errors, raw JSON and address-bearing URLs behind this boundary.
// Check each chunk too, since the response may have no Content-Length.
pub(crate) async fn read_json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
    limit: usize,
) -> Option<T> {
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > limit - body.len() {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}
