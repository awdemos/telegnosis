//! Serial transport for user-supplied radio/underwater-acoustic/satellite modems.
//!
//! Protocol: each frame is a 4-byte little-endian length prefix followed by
//! exactly `len` bytes (bounded to 64 KiB). The `SerialIo` trait lets any
//! serial-ish backend be plugged in — including the fake modem used in tests.
//! Real hardware support lives behind the optional `serial` feature.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::{LinkStatus, Transport, TransportError, TransportInfo};

/// Maximum frame we accept/send over serial (64 KiB) — way above the wire
/// protocol's own limits; the protocol layer is the real gate.
pub const MAX_SERIAL_FRAME: usize = 65536;

/// Trait abstracting bytes-in / bytes-out. Real hardware or a fake modem.
pub trait SerialIo: Send {
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()>;
    fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()>;
    /// Read up to `buf.len()` bytes currently available; returns Ok(0) when idle/timed out.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
}

pub struct SerialTransport<S: SerialIo> {
    io: S,
    name: String,
    mtu: usize,
    rx: VecDeque<u8>,
}

impl<S: SerialIo> SerialTransport<S> {
    pub fn new(io: S, name: &str, mtu: usize) -> Self {
        Self {
            io,
            name: name.to_string(),
            mtu,
            rx: VecDeque::new(),
        }
    }

    fn len_at(&self, pos: usize) -> Option<usize> {
        if pos + 4 > self.rx.len() {
            return None;
        }
        Some(u32::from_le_bytes([
            self.rx[pos],
            self.rx[pos + 1],
            self.rx[pos + 2],
            self.rx[pos + 3],
        ]) as usize)
    }

    fn is_valid_chain_to_end(&self, start: usize) -> bool {
        let mut pos = start;
        let mut steps = 0;
        loop {
            if pos == self.rx.len() {
                return true;
            }
            if steps >= 64 {
                return false;
            }
            let Some(len) = self.len_at(pos) else {
                return false;
            };
            if len > MAX_SERIAL_FRAME || pos + 4 + len > self.rx.len() {
                return false;
            }
            pos += 4 + len;
            steps += 1;
        }
    }

    /// Find a plausible offset in the buffer that forms complete length-prefixed
    /// frames reaching the end of currently buffered bytes.
    fn resync_to_chain(&mut self) -> bool {
        let limit = self.rx.len().saturating_sub(3).min(256);
        for i in 1..limit {
            if let Some(len) = self.len_at(i) {
                if len <= MAX_SERIAL_FRAME && self.is_valid_chain_to_end(i) {
                    self.rx.drain(..i);
                    return true;
                }
            }
        }
        false
    }
}

impl<S: SerialIo> Transport for SerialTransport<S> {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: self.name.clone(),
            mtu: self.mtu,
            full_duplex: true,
            unidirectional: false,
            capabilities: vec!["serial".into(), "half-duplex".into()],
        }
    }

    fn status(&self) -> LinkStatus {
        LinkStatus::Up
    }

    async fn mtu(&self) -> usize {
        self.mtu
    }

    async fn send(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.len() > MAX_SERIAL_FRAME {
            return Err(TransportError::Unavailable("serial frame too large".into()));
        }
        let mut buf = Vec::with_capacity(4 + frame.len());
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(frame);
        self.io
            .write_all(&buf)
            .map_err(|e| TransportError::Io(e.to_string()))?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        let mut chunk = [0u8; 4096];
        loop {
            // Bound synchronous resync work between yields so continuous noise
            // cannot starve the executor or defeat tokio::time::timeout.
            let mut popped = 0usize;
            while self.rx.len() >= 4 && popped < 256 {
                let len =
                    u32::from_le_bytes([self.rx[0], self.rx[1], self.rx[2], self.rx[3]]) as usize;
                if len > MAX_SERIAL_FRAME {
                    if popped == 0 && self.resync_to_chain() {
                        continue;
                    }
                    let _ = self.rx.pop_front();
                    popped += 1;
                    continue;
                }
                if self.rx.len() >= 4 + len {
                    let frame: Vec<u8> = self.rx.iter().skip(4).take(len).copied().collect();
                    self.rx.drain(..4 + len);
                    return Ok(Some(frame));
                }
                break;
            }
            while self.rx.len() > MAX_SERIAL_FRAME + 4096 {
                let _ = self.rx.pop_front();
            }
            if popped > 0 {
                tokio::task::yield_now().await;
            }

            match self.io.read(&mut chunk) {
                Ok(0) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Ok(n) => {
                    self.rx.extend(&chunk[..n]);
                    tokio::task::yield_now().await;
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::NotFound
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    return Err(TransportError::Closed);
                }
                Err(e) => return Err(TransportError::Io(e.to_string())),
            }
        }
    }
}

/// In-process fake serial modem for development and testing.
/// No hardware is claimed; this exercises framing and byte-stream logic.
pub struct FakeModem {
    direction: Direction,
    link: Arc<FakeLink>,
    read_pending: Arc<Mutex<VecDeque<u8>>>, // bytes buffered for THIS side to read
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    A,
    B,
}

struct FakeLink {
    a_read: Arc<Mutex<VecDeque<u8>>>, // feeds side A's read
    b_read: Arc<Mutex<VecDeque<u8>>>, // feeds side B's read
}

impl FakeModem {
    pub fn name(&self) -> &str {
        match self.direction {
            Direction::A => "fake-modem-a",
            Direction::B => "fake-modem-b",
        }
    }
}

/// A pair of fake modems; each side's writes appear in the other side's reads.
pub fn fake_modem_pair() -> (FakeModem, FakeModem) {
    let link = Arc::new(FakeLink {
        a_read: Arc::new(Mutex::new(VecDeque::new())),
        b_read: Arc::new(Mutex::new(VecDeque::new())),
    });
    let a = FakeModem {
        direction: Direction::A,
        link: link.clone(),
        read_pending: link.a_read.clone(),
    };
    let b = FakeModem {
        direction: Direction::B,
        link: link.clone(),
        read_pending: link.b_read.clone(),
    };
    (a, b)
}

impl SerialIo for FakeModem {
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        // write to the peer's read queue
        let target = match self.direction {
            Direction::A => self.link.b_read.clone(),
            Direction::B => self.link.a_read.clone(),
        };
        let mut q = target.lock().unwrap();
        q.extend(bytes.iter());
        Ok(())
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        let mut q = self.read_pending.lock().unwrap();
        if q.len() < buf.len() {
            // treat short buffer as EOF (no data available synchronously)
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "not enough bytes in fake buffer",
            ));
        }
        for b in buf.iter_mut() {
            *b = q.pop_front().unwrap();
        }
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut q = self.read_pending.lock().unwrap();
        let n = buf.len().min(q.len());
        for slot in buf.iter_mut().take(n) {
            *slot = q.pop_front().unwrap_or(0);
        }
        Ok(n)
    }
}

#[cfg(feature = "serial")]
pub mod real {
    //! Real serial port adapter (used by the `serial` feature).
    use super::SerialIo;
    use std::io;

    pub struct SerialPort {
        port: Box<dyn serialport::SerialPort>,
    }

    impl SerialPort {
        pub fn open(port_name: &str, baud_rate: u32) -> io::Result<Self> {
            let port = serialport::new(port_name, baud_rate)
                .timeout(std::time::Duration::from_millis(500))
                .open()?;
            Ok(Self { port })
        }
    }

    impl SerialIo for SerialPort {
        fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
            use std::io::Write;
            self.port.write_all(bytes)
        }
        fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
            use std::io::Read;
            self.port.read_exact(buf)
        }
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            use std::io::Read;
            match self.port.read(buf) {
                Ok(n) => Ok(n),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => Ok(0),
                Err(e) => Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fake_modem_delivers_frames() {
        let (modem_a, modem_b) = fake_modem_pair();
        let mut sa = SerialTransport::new(modem_a, "test-a", 128);
        let mut sb = SerialTransport::new(modem_b, "test-b", 128);
        sa.send(b"hello").await.unwrap();
        let got = sb.recv().await.unwrap().unwrap();
        assert_eq!(got, b"hello");
    }

    #[tokio::test]
    async fn fake_modem_no_duplication() {
        let (modem_a, modem_b) = fake_modem_pair();
        let mut sa = SerialTransport::new(modem_a, "a", 128);
        let mut sb = SerialTransport::new(modem_b, "b", 128);
        sa.send(b"x").await.unwrap();
        sa.send(b"y").await.unwrap();
        assert_eq!(sb.recv().await.unwrap().unwrap(), b"x");
        assert_eq!(sb.recv().await.unwrap().unwrap(), b"y");
    }

    #[tokio::test]
    async fn partial_frame_across_delayed_reads_does_not_desync() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        // Partial 4-byte length prefix arrives first.
        modem_a.write_all(&[5, 0]).unwrap();
        let mut sb = SerialTransport::new(modem_b, "b", 128);
        let handle = tokio::spawn(async move { sb.recv().await });
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert!(!handle.is_finished(), "recv must wait for full frame");
        // Remainder of length + part of body, then last byte.
        modem_a.write_all(&[0, 0, b'h', b'e']).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        modem_a.write_all(b"llo").unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("recv completed before timeout")
            .expect("task joined")
            .expect("recv ok");
        assert_eq!(got, Some(b"hello".to_vec()));
    }

    #[tokio::test]
    async fn broken_pipe_maps_to_closed_transport_error() {
        struct Broken;
        impl SerialIo for Broken {
            fn write_all(&mut self, _: &[u8]) -> std::io::Result<()> {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "hup"))
            }
            fn read_exact(&mut self, _: &mut [u8]) -> std::io::Result<()> {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "hup"))
            }
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "hup"))
            }
        }
        let mut t = SerialTransport::new(Broken, "broken", 128);
        let err = tokio::time::timeout(std::time::Duration::from_secs(1), t.recv())
            .await
            .expect("returns promptly")
            .expect_err("closed error");
        assert_eq!(err, crate::TransportError::Closed);
    }

    #[tokio::test]
    async fn continuous_noise_stream_is_preemptible_by_tokio_timeout() {
        struct Noise;
        impl SerialIo for Noise {
            fn write_all(&mut self, _: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
            fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
                buf.fill(0xFF);
                Ok(())
            }
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(0xFF);
                Ok(buf.len())
            }
        }
        let mut t = SerialTransport::new(Noise, "noise", 128);
        let res = tokio::time::timeout(std::time::Duration::from_millis(500), t.recv()).await;
        assert!(res.is_err(), "tokio timeout must preempt noise resync loop");
    }

    #[tokio::test]
    async fn oversize_noise_prefix_resyncs_to_valid_frame() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        modem_a.write_all(&70_000u32.to_le_bytes()).unwrap();
        modem_a.write_all(b"noise").unwrap();
        let mut sb = SerialTransport::new(modem_b, "b", 128);
        let handle = tokio::spawn(async move { sb.recv().await });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let mut good = Vec::new();
        good.extend_from_slice(&5u32.to_le_bytes());
        good.extend_from_slice(b"world");
        modem_a.write_all(&good).unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("recv completed")
            .expect("task joined")
            .expect("recv ok");
        assert_eq!(got, Some(b"world".to_vec()));
    }
}
