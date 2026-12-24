//! Framed TCP connection that reads and writes fixed-size 512-byte cells.
//!
//! Cells are encrypted with a counter that both ends advance in step, so the
//! byte stream must never lose its place: a cell is always received whole and
//! always sent whole. `recv` and `send` are therefore cancel-safe. Dropping
//! either future before it completes (a `select!` branch that lost, a timeout)
//! keeps the unfinished cell in the connection, and the next call goes on from
//! there.

use crate::cell::{Cell, CELL_SIZE};
use crate::TransportError;
use bytes::BytesMut;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

/// The part of the next cell that has arrived so far.
struct PartialCell {
    buf: [u8; CELL_SIZE],
    filled: usize,
}

impl PartialCell {
    fn new() -> Self {
        Self {
            buf: [0u8; CELL_SIZE],
            filled: 0,
        }
    }

    /// Complete the cell from `source`. `read` never takes bytes it does not
    /// report, so nothing is lost when this future is dropped.
    async fn recv(
        &mut self,
        source: &mut (impl AsyncRead + Unpin),
    ) -> Result<Cell, TransportError> {
        while self.filled < CELL_SIZE {
            match source.read(&mut self.buf[self.filled..]).await {
                Ok(0) => return Err(TransportError::ConnectionClosed),
                Ok(n) => self.filled += n,
                Err(e) => return Err(TransportError::Io(format!("read cell: {}", e))),
            }
        }
        self.filled = 0;
        Cell::from_bytes(&self.buf)
    }
}

/// Queue `cell` behind whatever an earlier, cancelled call left in `unsent`,
/// then write all of it.
async fn send_cell(
    sink: &mut (impl AsyncWrite + Unpin),
    unsent: &mut BytesMut,
    cell: &Cell,
) -> Result<(), TransportError> {
    unsent.extend_from_slice(&cell.to_bytes());
    sink.write_all_buf(unsent)
        .await
        .map_err(|e| TransportError::Io(format!("write cell: {}", e)))
}

/// A TCP connection that speaks the GPTL cell protocol.
///
/// All reads and writes are in terms of fixed 512-byte cells.
pub struct RelayConn {
    stream: TcpStream,
    partial: PartialCell,
    unsent: BytesMut,
}

impl RelayConn {
    /// Wrap an already-established TCP stream.
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            partial: PartialCell::new(),
            unsent: BytesMut::with_capacity(CELL_SIZE),
        }
    }

    /// Connect to a relay at `addr` and return a wrapped connection.
    pub async fn connect(addr: SocketAddr) -> Result<Self, TransportError> {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| TransportError::Io(format!("connect to {}: {}", addr, e)))?;
        // Disable Nagle — we always send full 512-byte cells.
        let _ = stream.set_nodelay(true);
        Ok(Self::new(stream))
    }

    /// Send one cell. Cancel-safe: the next `send` finishes an interrupted one.
    pub async fn send(&mut self, cell: &Cell) -> Result<(), TransportError> {
        send_cell(&mut self.stream, &mut self.unsent, cell).await
    }

    /// Receive one cell (waits until all 512 bytes have arrived). Cancel-safe.
    pub async fn recv(&mut self) -> Result<Cell, TransportError> {
        self.partial.recv(&mut self.stream).await
    }

    /// Gracefully shut down the write half.
    pub async fn shutdown(&mut self) {
        let _ = self.stream.shutdown().await;
    }

    /// Return the peer's remote address, if available.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr().ok()
    }

    /// Consume the connection and return the underlying `TcpStream`. This drops
    /// an unfinished cell; [`Self::into_split`] keeps it.
    pub fn into_inner(self) -> TcpStream {
        self.stream
    }

    /// Split into halves that can be used from different tasks. An unfinished
    /// cell moves along with the half it belongs to.
    pub fn into_split(self) -> (CellReader, CellWriter) {
        let (read_half, write_half) = self.stream.into_split();
        (
            CellReader {
                half: read_half,
                partial: self.partial,
            },
            CellWriter {
                half: write_half,
                unsent: self.unsent,
            },
        )
    }
}

/// The receiving half of a [`RelayConn`].
pub struct CellReader {
    half: OwnedReadHalf,
    partial: PartialCell,
}

impl CellReader {
    /// Receive one cell (waits until all 512 bytes have arrived). Cancel-safe.
    pub async fn recv(&mut self) -> Result<Cell, TransportError> {
        self.partial.recv(&mut self.half).await
    }
}

/// The sending half of a [`RelayConn`].
pub struct CellWriter {
    half: OwnedWriteHalf,
    unsent: BytesMut,
}

impl CellWriter {
    /// Send one cell. Cancel-safe: the next `send` finishes an interrupted one.
    pub async fn send(&mut self, cell: &Cell) -> Result<(), TransportError> {
        send_cell(&mut self.half, &mut self.unsent, cell).await
    }

    /// Gracefully shut down the write half.
    pub async fn shutdown(&mut self) {
        let _ = self.half.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cell::CellType;
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_send_recv_cell_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut conn = RelayConn::new(stream);
            conn.recv().await.unwrap()
        });

        let mut client = RelayConn::connect(addr).await.unwrap();
        let mut cell = Cell::new(99, CellType::Create);
        cell.payload[0] = 0xBE;
        cell.payload[506] = 0xEF;
        client.send(&cell).await.unwrap();

        let received = server.await.unwrap();
        assert_eq!(received.circuit_id, 99);
        assert!(matches!(received.cell_type, CellType::Create));
        assert_eq!(received.payload[0], 0xBE);
        assert_eq!(received.payload[506], 0xEF);
    }

    #[tokio::test]
    async fn test_multiple_cells_in_sequence() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut conn = RelayConn::new(stream);
            let c1 = conn.recv().await.unwrap();
            let c2 = conn.recv().await.unwrap();
            (c1, c2)
        });

        let mut client = RelayConn::connect(addr).await.unwrap();
        let cell1 = Cell::new(1, CellType::Padding);
        let cell2 = Cell::new(2, CellType::Destroy);
        client.send(&cell1).await.unwrap();
        client.send(&cell2).await.unwrap();

        let (r1, r2) = server.await.unwrap();
        assert_eq!(r1.circuit_id, 1);
        assert_eq!(r2.circuit_id, 2);
    }

    #[tokio::test]
    async fn test_connection_closed_returns_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Server: accept then immediately close
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });

        let mut client = RelayConn::connect(addr).await.unwrap();
        let result = client.recv().await;
        assert!(matches!(result, Err(TransportError::ConnectionClosed)));
    }

    #[tokio::test]
    async fn test_peer_addr_is_set() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let _ = listener.accept().await.unwrap();
        });

        let conn = RelayConn::connect(addr).await.unwrap();
        assert!(conn.peer_addr().is_some());
    }

    #[tokio::test]
    async fn test_partial_write_then_close_returns_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            use tokio::io::AsyncWriteExt;
            stream.write_all(&[0u8; 100]).await.unwrap();
            drop(stream);
        });

        let mut client = RelayConn::connect(addr).await.unwrap();
        let result = client.recv().await;
        assert!(result.is_err(), "partial cell read must return an error");
    }

    #[tokio::test]
    async fn test_into_inner_returns_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = listener.accept().await.unwrap();
        });
        let conn = RelayConn::connect(addr).await.unwrap();
        let _tcp = conn.into_inner();
    }

    #[tokio::test]
    async fn test_recv_keeps_a_partial_cell_when_cancelled() {
        let (mut conn, mut peer) = connected_pair().await;
        let mut first = Cell::new(7, CellType::Relay);
        first.payload.fill(0xA1);
        let mut second = Cell::new(8, CellType::Relay);
        second.payload.fill(0xB2);
        let wire = [first.to_bytes(), second.to_bytes()].concat();

        // Cut inside the first cell, at the cell boundary and inside the
        // second cell. Every cut interrupts a `recv`.
        let mut received = Vec::new();
        let mut sent = 0;
        for cut in [1, 300, 511, 512, 900, 1024] {
            peer.write_all(&wire[sent..cut]).await.unwrap();
            sent = cut;
            while let Ok(cell) = tokio::time::timeout(Duration::from_millis(50), conn.recv()).await
            {
                received.push(cell.unwrap());
            }
        }

        assert_eq!(received.len(), 2);
        assert_eq!(received[0].to_bytes(), first.to_bytes());
        assert_eq!(received[1].to_bytes(), second.to_bytes());
    }

    #[tokio::test]
    async fn test_into_split_keeps_a_partial_cell() {
        let (mut conn, mut peer) = connected_pair().await;
        let mut cell = Cell::new(7, CellType::Relay);
        cell.payload.fill(0xA1);
        let wire = cell.to_bytes();

        peer.write_all(&wire[..200]).await.unwrap();
        let cancelled = tokio::time::timeout(Duration::from_millis(50), conn.recv()).await;
        assert!(cancelled.is_err());

        let (mut reader, _writer) = conn.into_split();
        peer.write_all(&wire[200..]).await.unwrap();
        assert_eq!(reader.recv().await.unwrap().to_bytes(), wire);
    }

    #[tokio::test]
    async fn test_send_finishes_a_cancelled_cell_first() {
        // A sink that takes a few bytes at a time, so that a send can be
        // dropped in the middle of a cell.
        let (mut sink, mut peer) = tokio::io::duplex(100);
        let mut unsent = BytesMut::new();
        let mut first = Cell::new(7, CellType::Relay);
        first.payload.fill(0xA1);
        let last = Cell::new(7, CellType::Destroy);

        let cancelled = tokio::time::timeout(
            Duration::from_millis(50),
            send_cell(&mut sink, &mut unsent, &first),
        )
        .await;
        assert!(cancelled.is_err());

        let mut wire = vec![0u8; 2 * CELL_SIZE];
        let (sent, received) = tokio::join!(
            send_cell(&mut sink, &mut unsent, &last),
            peer.read_exact(&mut wire),
        );
        sent.unwrap();
        received.unwrap();
        assert_eq!(wire, [first.to_bytes(), last.to_bytes()].concat());
    }

    /// A `RelayConn` and the raw socket at its other end.
    async fn connected_pair() -> (RelayConn, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (conn, accepted) = tokio::join!(RelayConn::connect(addr), listener.accept());
        (conn.unwrap(), accepted.unwrap().0)
    }
}
