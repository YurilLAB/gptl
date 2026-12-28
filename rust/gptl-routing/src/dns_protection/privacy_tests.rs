use super::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn answer_for(query: &[u8]) -> Vec<u8> {
    let mut answer = query.to_vec();
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[7] = 1;
    // A, IN, 3-second TTL, 192.0.2.4
    answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 3, 0, 4, 192, 0, 2, 4]);
    answer
}

#[tokio::test]
async fn external_dns_requires_explicit_selection_and_enabled_protection() {
    let manager = crate::RoutingManager::new(RoutingConfig::default());
    assert!(matches!(
        manager.protect_dns("example.org").await,
        Err(RoutingError::DnsProviderRequired)
    ));
    let manager = crate::RoutingManager::new(RoutingConfig {
        dns_protection: false,
        ..Default::default()
    })
    .with_dns_provider(DnsProvider::Quad9);
    assert!(matches!(
        manager.protect_dns("example.org").await,
        Err(RoutingError::DnsProtectionDisabled)
    ));
    for provider in [
        DnsProvider::Cloudflare,
        DnsProvider::Google,
        DnsProvider::Quad9,
    ] {
        let (host, server) = provider.endpoint(443);
        let (dot_host, dot_server) = provider.endpoint(853);
        assert_eq!(host, dot_host);
        assert_eq!(server.ip(), dot_server.ip());
        assert_eq!(server.port(), 443);
        assert_eq!(dot_server.port(), 853);
    }
}

#[test]
fn answers_must_match_the_question_and_declared_answer_section() {
    let query = build_dns_query("example.org").unwrap();
    let answer = answer_for(&query);
    for end in 0..answer.len() {
        assert!(parse_dns_response(&answer[..end], &query).is_err());
    }
    for position in [0, 13, query.len() - 1] {
        let mut changed = answer.clone();
        changed[position] ^= 1;
        assert!(parse_dns_response(&changed, &query).is_err());
    }
    for (index, value) in [(2, 0x83), (3, 0x83), (7, 0), (7, 2), (query.len() + 5, 2)] {
        let mut changed = answer.clone();
        changed[index] = value;
        assert!(parse_dns_response(&changed, &query).is_err());
    }
    let mut unrelated = answer[..query.len()].to_vec();
    unrelated.extend_from_slice(b"\x05other\xc0\x14");
    unrelated.extend_from_slice(&answer[query.len() + 2..]);
    assert!(parse_dns_response(&unrelated, &query).is_err());
    let mut extra = answer.clone();
    extra[11] = 1;
    extra.extend_from_slice(&answer[query.len()..]);
    assert_eq!(
        parse_dns_response(&extra, &query).unwrap().addresses.len(),
        1
    );
}

#[test]
fn aliases_bound_cache_lifetime_and_zero_ttl_is_not_stored() {
    let query = build_dns_query("example.org").unwrap();
    let answer = answer_for(&query);
    let mut alias = answer[..query.len()].to_vec();
    alias[7] = 2;
    // example.org CNAME www.example.org, valid for one second.
    alias.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 1, 0, 6]);
    alias.extend_from_slice(b"\x03www\xc0\x0c");
    alias.extend_from_slice(&[0xc0, (query.len() + 12) as u8]);
    alias.extend_from_slice(&answer[query.len() + 2..]);
    let parsed = parse_dns_response(&alias, &query).unwrap();
    assert_eq!(parsed.ttl, Duration::from_secs(1));
    let mut cache = DnsCache {
        entries: HashMap::new(),
        max_ttl: Duration::from_secs(300),
    };
    cache.store("example.org".into(), parsed);
    assert!(cache.entries["example.org"].expires_at <= Instant::now() + Duration::from_secs(1));
    alias[query.len() + 9] = 0;
    cache.entries.clear();
    cache.store(
        "example.org".into(),
        parse_dns_response(&alias, &query).unwrap(),
    );
    assert!(cache.entries.is_empty());
}

async fn loopback_response(query: &[u8], response: Vec<u8>) -> Result<DnsAnswer, RoutingError> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/dns-query", listener.local_addr().unwrap());
    // The fixture is the only caller that allows HTTP.
    let client = doh_client().https_only(false).no_proxy().build().unwrap();
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut headers).await.unwrap(), 0);
        }
        assert!(headers.starts_with("POST /dns-query HTTP/1.1\r\n"));
        assert!(!headers.contains("example.org"));
        let mut body = vec![0; query.len()];
        reader.read_exact(&mut body).await.unwrap();
        assert_eq!(body, query);
        let _ = reader.into_inner().write_all(&response).await;
    };
    let ((), result) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(server, send_doh(client.post(url), query.to_vec()))
    })
    .await
    .unwrap();
    result
}

#[tokio::test]
async fn local_http_fixture_checks_doh_media_type_size_and_redirects() {
    let query = build_dns_query("example.org").unwrap();
    let answer = answer_for(&query);
    let response = |mime: &str, length: usize| {
        let mut reply =
            format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {length}\r\n\r\n")
                .into_bytes();
        reply.extend_from_slice(&answer);
        reply
    };
    let mime = "application/dns-message";
    let valid = loopback_response(&query, response(mime, answer.len()))
        .await
        .unwrap();
    assert_eq!(serialize_response(&valid.addresses), [192, 0, 2, 4]);
    let sink = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    let redirect = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/sentinel\r\nContent-Length: 0\r\n\r\n", sink.local_addr().unwrap());
    for reply in [
        response("text/plain", answer.len()),
        response(mime, MAX_DNS_BYTES + 1),
        redirect.into_bytes(),
    ] {
        let Err(error) = loopback_response(&query, reply).await else {
            panic!("unexpected answer")
        };
        assert!(!error.to_string().contains("example.org"));
        assert!(!error.to_string().contains("sentinel"));
    }
    assert_eq!(
        sink.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
