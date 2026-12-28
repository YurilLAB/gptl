use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn providers_require_opt_in_and_never_receive_private_addresses() {
    let mut intel = ThreatIntelligence::new().with_fail_closed(true);
    // Even a future regression cannot send a request with this invalid header.
    let key = "test-sentinel\n".to_string();
    for feed in [
        ThreatFeed::AbuseIpDb {
            api_key: key.clone(),
        },
        ThreatFeed::VirusTotal {
            api_key: key.clone(),
        },
        ThreatFeed::AlienVaultOtx {
            api_key: key.clone(),
        },
    ] {
        intel.add_feed(feed);
    }
    assert!(!intel.external_feeds);
    let ip = "1.1.1.1".parse().unwrap();
    assert!(may_disclose(ip));
    assert!(may_disclose("2606:4700:4700::1111".parse().unwrap()));
    assert_eq!(intel.check_ip(ip).await.unwrap().sources, ["fail-closed"]);
    assert_eq!(intel.get_stats().await.feed_errors, 3);
    assert!(matches!(
        intel.report_ip(ip, ThreatCategory::Spam, "sentinel").await,
        Err(crate::RelayError::AuthorizationFailed(_))
    ));
    let intel = intel.with_external_feeds(true);
    for address in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.1.2",
        "192.0.0.2",
        "192.168.1.1",
        "100.64.0.1",
        "198.18.0.1",
        "192.0.2.183",
        "255.255.255.255",
        "::1",
        "::ffff:10.0.0.1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "3fff::1",
        "2002::1",
        "64:ff9b::a00:1",
        "::192.168.1.1",
    ] {
        let ip = address.parse().unwrap();
        for feed in &intel.feeds {
            assert!(matches!(
                feed.query(ip).await,
                Err(ThreatFeedError::PrivacyRestricted)
            ));
        }
        let err = intel
            .report_ip(ip, ThreatCategory::Spam, "sentinel")
            .await
            .unwrap_err();
        assert!(matches!(err, crate::RelayError::AuthorizationFailed(_)));
        assert!(!err.to_string().contains(address));
        assert!(!err.to_string().contains("sentinel"));
    }
    assert_eq!(intel.get_stats().await.ips_reported, 0);
}

#[tokio::test]
async fn local_verdict_is_canonical_and_cache_expiration_applies_to_public_reads() {
    let ip = "192.0.2.183".parse().unwrap();
    let mapped = "::ffff:192.0.2.183".parse().unwrap();
    let verdict = ThreatIntelligence::from_blocklist("192.0.2.183")
        .unwrap()
        .check_ip(ip)
        .await
        .unwrap();
    let mut intel = ThreatIntelligence::new().with_cache_ttl(Duration::seconds(1));
    intel.add_feed(ThreatFeed::LocalBlocklist {
        entries: vec![(mapped, verdict)],
    });
    assert_eq!(intel.check_ip(ip).await.unwrap().ip, ip);
    assert_eq!(intel.get_cached(mapped).await.unwrap().ip, ip);
    intel.cache.get_mut().get_mut(&ip).unwrap().0 -= Elapsed::from_secs(2);
    assert!(intel.get_cached(ip).await.is_none());
    assert!(intel.cache.get_mut().is_empty());
    let intel = intel.with_cache_ttl(Duration::ZERO);
    assert_eq!(intel.check_ip(mapped).await.unwrap().ip, ip);
    assert!(intel.get_cached(ip).await.is_none());
}

// Only relax HTTPS for this loopback fixture. Exercise the same redirect and
// header policies as both production request types, without a proxy or DNS.
async fn mock_request(
    method: reqwest::Method,
    reply: String,
) -> Result<serde_json::Value, ThreatFeedError> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/sentinel-ip", listener.local_addr().unwrap());
    let client = provider_http::client_builder()
        .https_only(false)
        .no_proxy()
        .build()
        .unwrap();
    let header = api_header("sentinel-key").unwrap();
    assert!(header.is_sensitive());
    assert!(!format!("{header:?}").contains("sentinel"));
    let request = client.request(method, &url).header("Key", header);
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        while !data.windows(4).any(|w| w == b"\r\n\r\n") {
            assert_ne!(stream.read_buf(&mut data).await.unwrap(), 0);
        }
        assert!(String::from_utf8(data)
            .unwrap()
            .to_ascii_lowercase()
            .contains("key: sentinel-key"));
        // A client rejecting a large body may close before all bytes are written.
        let _ = stream.write_all(reply.as_bytes()).await;
    };
    let client = async {
        let response = send_feed_request(request).await?;
        // Read the body concurrently with the server for large fixtures.
        read_feed_json(response).await
    };
    let (_, result) = tokio::time::timeout(Elapsed::from_secs(15), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    result
}

#[tokio::test]
async fn http_and_redirects_cannot_forward_feed_credentials() {
    for key in ["", "  ", "sentinel\r\n"] {
        assert!(api_header(key).is_err());
    }
    let sink = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    let url = format!("http://{}/sentinel", sink.local_addr().unwrap());
    assert_eq!(
        query_json(&url, "Key", "sentinel").await.unwrap_err(),
        ThreatFeedError::Unavailable
    );
    for method in [reqwest::Method::GET, reqwest::Method::POST] {
        let redirect = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n"
        );
        let err = mock_request(method, redirect).await.unwrap_err();
        assert_eq!(err, ThreatFeedError::Unavailable);
        assert!(!err.to_string().contains("sentinel"));
        assert_eq!(
            sink.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn feed_json_read_is_bounded_for_fixed_and_streamed_bodies() {
    let get = |reply| mock_request(reqwest::Method::GET, reply);
    let valid = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    assert_eq!(get(valid.into()).await.unwrap(), serde_json::json!({}));
    for reply in [
        "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nsentinel".to_string(),
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", MAX_RESPONSE_BYTES + 1),
        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{{}}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            MAX_RESPONSE_BYTES, " ".repeat(MAX_RESPONSE_BYTES)),
    ] {
        assert_eq!(get(reply).await.unwrap_err(), ThreatFeedError::InvalidResponse);
    }
}
