//! Data-path tests: a real SOCKS5 proxy, one or two real relays and real
//! loopback sockets, all in this process.
//!
//! They cover what a round trip of a few bytes cannot:
//!
//!   * cells that arrive in pieces, as they do over any real network path,
//!   * both directions busy at the same time,
//!   * one side finishing while the other still has data to send,
//!   * circuits being released however a connection ends.
//!
//! The time limits are fuses for a hung transfer, not measurements.

use gptl_transport::bootstrap::{BootstrapConfig, RelayDescriptor};
use gptl_transport::handshake::RelayStaticKey;
use gptl_transport::proxy::{self, ProxyConfig};
use gptl_transport::relay_node::{RelayNode, RelayOptions};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

const FUSE: Duration = Duration::from_secs(30);

async fn within<F: Future>(what: &str, future: F) -> F::Output {
    match tokio::time::timeout(FUSE, future).await {
        Ok(output) => output,
        Err(_) => panic!("{what}: no result after {FUSE:?}"),
    }
}

/// Bytes whose value depends on their position, so that lost, repeated or
/// reordered data cannot go unnoticed.
fn pattern(len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect()
}

fn assert_same(what: &str, got: &[u8], want: &[u8]) {
    if got != want {
        let same = got.iter().zip(want).take_while(|(a, b)| a == b).count();
        panic!(
            "{what}: got {} of {} bytes, the first {same} of them correct",
            got.len(),
            want.len()
        );
    }
}

/// Start a server on loopback that runs `serve` for every connection.
async fn server<F, Fut>(serve: F) -> SocketAddr
where
    F: Fn(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream));
        }
    });
    addr
}

async fn echo_server() -> SocketAddr {
    server(|mut stream| async move {
        let (mut from, mut to) = stream.split();
        let _ = tokio::io::copy(&mut from, &mut to).await;
    })
    .await
}

/// A network path that delivers data in `piece`-sized pieces, `delay` apart.
/// Aborting the returned task cuts every connection that goes through it.
async fn segmented_path(
    to: SocketAddr,
    piece: usize,
    delay: Duration,
) -> (SocketAddr, JoinHandle<()>) {
    async fn pump(
        mut from: impl AsyncRead + Unpin,
        mut to: impl AsyncWrite + Unpin,
        piece: usize,
        delay: Duration,
    ) {
        let mut buf = vec![0u8; piece];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            if to.write_all(&buf[..n]).await.is_err() {
                return;
            }
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        let _ = to.shutdown().await;
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((near, _)) = listener.accept().await {
            connections.spawn(async move {
                let Ok(far) = TcpStream::connect(to).await else {
                    return;
                };
                near.set_nodelay(true).unwrap();
                far.set_nodelay(true).unwrap();
                let (near_read, near_write) = near.into_split();
                let (far_read, far_write) = far.into_split();
                tokio::join!(
                    pump(near_read, far_write, piece, delay),
                    pump(far_read, near_write, piece, delay),
                );
            });
        }
    });
    (addr, task)
}

/// A client proxy and the relays behind it.
struct Network {
    proxy: SocketAddr,
    relays: Vec<Arc<RelayNode>>,
    paths: Vec<JoinHandle<()>>,
}

impl Network {
    /// `segments` is the piece size and delay of the path in front of every
    /// relay, or `None` to connect to the relays directly.
    async fn start(hops: usize, segments: Option<(usize, Duration)>) -> Self {
        let mut relays = Vec::new();
        let mut paths = Vec::new();
        let mut directory = Vec::new();
        for i in 0..hops {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut address = listener.local_addr().unwrap();
            let node = Arc::new(RelayNode::new(
                RelayStaticKey::generate(),
                RelayOptions::default().with_allow_private(true),
            ));
            tokio::spawn(Arc::clone(&node).run(listener));
            if let Some((piece, delay)) = segments {
                let (path, task) = segmented_path(address, piece, delay).await;
                address = path;
                paths.push(task);
            }
            directory.push(RelayDescriptor {
                nickname: format!("relay{i}"),
                address: address.to_string(),
                pubkey_hex: hex::encode(node.public_key()),
            });
            relays.push(node);
        }

        // `proxy::run` binds the address itself, so find a free port first.
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = free.local_addr().unwrap();
        drop(free);
        let mut config =
            ProxyConfig::new_single_hop(proxy, Arc::new(BootstrapConfig { relays: directory }));
        config.hop_count = hops;
        tokio::spawn(proxy::run(config));

        Self {
            proxy,
            relays,
            paths,
        }
    }

    /// Open a connection to `target` through the proxy.
    async fn connect(&self, target: SocketAddr) -> TcpStream {
        within("SOCKS5 connect", async {
            let mut stream = loop {
                match TcpStream::connect(self.proxy).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            };
            stream.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0u8; 2];
            stream.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);

            let mut request = vec![5, 1, 0];
            match target.ip() {
                std::net::IpAddr::V4(ip) => {
                    request.push(1);
                    request.extend_from_slice(&ip.octets());
                }
                std::net::IpAddr::V6(ip) => {
                    request.push(4);
                    request.extend_from_slice(&ip.octets());
                }
            }
            request.extend_from_slice(&target.port().to_be_bytes());
            stream.write_all(&request).await.unwrap();
            let mut reply = [0u8; 10];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0, "the proxy refused the connection");
            stream
        })
        .await
    }

    /// Wait until no relay serves a circuit any more.
    async fn wait_until_idle(&self) {
        within("releasing the circuits", async {
            while self.relays.iter().any(|r| r.active_circuit_count() > 0) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
    }
}

/// Send `data` and receive the echo at the same time.
async fn echo(stream: TcpStream, data: &[u8]) {
    let (mut from, mut to) = stream.into_split();
    let mut got = vec![0u8; data.len()];
    let (sent, received) = within("echo", async {
        tokio::join!(to.write_all(data), from.read_exact(&mut got))
    })
    .await;
    sent.unwrap();
    received.unwrap();
    assert_same("echo", &got, data);
}

// ── Cells that arrive in pieces ───────────────────────────────────────────────

/// Download while also sending, over a path that splits cells. Every small
/// upload interrupts a client that is part-way through receiving a cell.
async fn download_in_pieces(hops: usize, piece: usize) {
    let want = Arc::new(pattern(100_000));
    let body = Arc::clone(&want);
    let target = server(move |stream| {
        let body = Arc::clone(&body);
        async move {
            let (mut from, mut to) = stream.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut from, &mut tokio::io::sink()).await });
            let _ = to.write_all(&body).await;
        }
    })
    .await;

    let network = Network::start(hops, Some((piece, Duration::from_millis(1)))).await;
    let (mut from, mut to) = network.connect(target).await.into_split();
    let chatter = tokio::spawn(async move {
        while to.write_all(b".").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    });

    let mut got = Vec::new();
    let mut limited = (&mut from).take(want.len() as u64);
    let _ = within("download", limited.read_to_end(&mut got)).await;
    assert_same("download", &got, &want);
    chatter.abort();
    drop(from);
    network.wait_until_idle().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn download_survives_1400_byte_pieces_over_one_hop() {
    download_in_pieces(1, 1400).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn download_survives_1460_byte_pieces_over_one_hop() {
    download_in_pieces(1, 1460).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn download_survives_1400_byte_pieces_over_two_hops() {
    download_in_pieces(2, 1400).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn download_survives_1460_byte_pieces_over_two_hops() {
    download_in_pieces(2, 1460).await;
}

// ── Both directions at once ───────────────────────────────────────────────────

async fn simultaneous_echo(hops: usize, len: usize) {
    let network = Network::start(hops, None).await;
    let target = echo_server().await;
    echo(network.connect(target).await, &pattern(len)).await;
    network.wait_until_idle().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn echo_100_kb_over_one_hop() {
    simultaneous_echo(1, 100_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn echo_1_mb_over_one_hop() {
    simultaneous_echo(1, 1_000_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn echo_100_kb_over_two_hops() {
    simultaneous_echo(2, 100_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn echo_1_mb_over_two_hops() {
    simultaneous_echo(2, 1_000_000).await;
}

// ── Half-close ────────────────────────────────────────────────────────────────

/// The application finishes sending first; the reply comes afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reply_arrives_after_the_application_stops_sending() {
    let target = server(|mut stream| async move {
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        request.reverse();
        stream.write_all(&request).await.unwrap();
    })
    .await;

    for hops in [1, 2] {
        let network = Network::start(hops, None).await;
        let mut stream = network.connect(target).await;
        let mut want = pattern(200_000);
        let mut got = Vec::new();
        within("request and reply", async {
            stream.write_all(&want).await.unwrap();
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut got).await.unwrap();
        })
        .await;
        want.reverse();
        assert_same("reply", &got, &want);
        network.wait_until_idle().await;
    }
}

/// The destination finishes sending first; the upload comes afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upload_continues_after_the_destination_stops_sending() {
    let (result_tx, mut result_rx) = tokio::sync::mpsc::channel(1);
    let target = server(move |mut stream| {
        let result_tx = result_tx.clone();
        async move {
            stream.write_all(b"go").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut upload = Vec::new();
            let _ = stream.read_to_end(&mut upload).await;
            let _ = result_tx.send(upload).await;
        }
    })
    .await;

    for hops in [1, 2] {
        let network = Network::start(hops, None).await;
        let mut stream = network.connect(target).await;
        let want = pattern(200_000);
        let got = within("greeting and upload", async {
            let mut greeting = Vec::new();
            stream.read_to_end(&mut greeting).await.unwrap();
            assert_eq!(greeting, b"go");
            let _ = stream.write_all(&want).await;
            let _ = stream.shutdown().await;
            result_rx.recv().await.unwrap()
        })
        .await;
        assert_same("upload", &got, &want);
        network.wait_until_idle().await;
    }
}

// ── Cleaning up ───────────────────────────────────────────────────────────────

/// The application disappears in the middle of a transfer that never ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn circuits_are_released_when_the_application_disconnects() {
    let (closed_tx, mut closed_rx) = tokio::sync::mpsc::channel(1);
    let target = server(move |mut stream| {
        let closed_tx = closed_tx.clone();
        async move {
            while stream.write_all(&[7u8; 4096]).await.is_ok() {}
            let _ = closed_tx.send(()).await;
        }
    })
    .await;

    for hops in [1, 2] {
        let network = Network::start(hops, None).await;
        let mut stream = network.connect(target).await;
        let mut some = vec![0u8; 100_000];
        within("start of the transfer", stream.read_exact(&mut some))
            .await
            .unwrap();
        drop(stream);
        network.wait_until_idle().await;
        within("closing the destination", closed_rx.recv()).await;
    }
}

/// The destination closes the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn circuits_are_released_when_the_destination_disconnects() {
    let target = server(|mut stream| async move {
        let _ = stream.write_all(b"bye").await;
    })
    .await;

    for hops in [1, 2] {
        let network = Network::start(hops, None).await;
        let mut stream = network.connect(target).await;
        let mut got = Vec::new();
        within("last words", stream.read_to_end(&mut got))
            .await
            .unwrap();
        assert_eq!(got, b"bye");
        drop(stream);
        network.wait_until_idle().await;
    }
}

/// A relay becomes unreachable while the circuit is idle. The application must
/// be told, whichever of the two relays it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn application_is_told_when_a_relay_is_lost() {
    let target = echo_server().await;
    for lost in [0, 1] {
        let network = Network::start(2, Some((4096, Duration::ZERO))).await;
        let mut stream = network.connect(target).await;
        let mut got = [0u8; 5];
        within("echo", async {
            stream.write_all(b"hello").await.unwrap();
            stream.read_exact(&mut got).await.unwrap();
        })
        .await;
        assert_eq!(&got, b"hello");

        network.paths[lost].abort();
        let end = within("end of the connection", stream.read(&mut got)).await;
        assert!(matches!(end, Ok(0) | Err(_)), "unexpected data: {end:?}");
        drop(stream);
        network.wait_until_idle().await;
    }
}

/// Many connections at once, each with its own circuit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_connections_do_not_disturb_each_other() {
    let network = Network::start(2, None).await;
    let target = echo_server().await;
    let mut transfers = JoinSet::new();
    for i in 0..8 {
        let stream = network.connect(target).await;
        transfers.spawn(async move { echo(stream, &pattern(150_000 + i)).await });
    }
    while let Some(transfer) = transfers.join_next().await {
        transfer.unwrap();
    }
    network.wait_until_idle().await;
}

#[tokio::test]
async fn ipv6_destination_over_two_hops() {
    let listener = match TcpListener::bind("[::1]:0").await {
        Ok(listener) => listener,
        Err(err) if err.kind() == std::io::ErrorKind::AddrNotAvailable => {
            eprintln!("IPv6 loopback unavailable, skipping IPv6 echo");
            return;
        }
        Err(err) => panic!("IPv6 bind failed: {err}"),
    };
    let target = listener.local_addr().unwrap();
    let network = Network::start(2, None).await;
    let stream = network.connect(target).await;
    let (mut destination, _) = within("IPv6 accept", listener.accept()).await.unwrap();
    let (mut reader, mut writer) = destination.split();
    let data = pattern(4096);
    let (_, copied) = within("IPv6 echo", async {
        tokio::join!(
            echo(stream, &data),
            tokio::io::copy(&mut reader, &mut writer)
        )
    })
    .await;
    assert_eq!(copied.unwrap(), data.len() as u64);
    drop(destination);
    network.wait_until_idle().await;
}
