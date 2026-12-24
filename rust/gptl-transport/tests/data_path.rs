//! Data-path tests: a real SOCKS5 proxy, one or two real relays and real
//! loopback sockets, all in this process.
//!
//! They cover what a round trip of a few bytes cannot: cells that arrive in
//! pieces, as they do over any real network path.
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

/// A network path that delivers data in `piece`-sized pieces, `delay` apart.
async fn segmented_path(to: SocketAddr, piece: usize, delay: Duration) -> SocketAddr {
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
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            tokio::spawn(async move {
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
    addr
}

/// A client proxy and the relays behind it.
struct Network {
    proxy: SocketAddr,
    relays: Vec<Arc<RelayNode>>,
}

impl Network {
    /// `segments` is the piece size and delay of the path in front of every
    /// relay, or `None` to connect to the relays directly.
    async fn start(hops: usize, segments: Option<(usize, Duration)>) -> Self {
        let mut relays = Vec::new();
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
                address = segmented_path(address, piece, delay).await;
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

        Self { proxy, relays }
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

            let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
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
