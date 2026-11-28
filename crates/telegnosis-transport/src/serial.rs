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
}

pub struct SerialTransport<S: SerialIo> {
    io: S,
    name: String,
    mtu: usize,
}

impl<S: SerialIo> SerialTransport<S> {
    pub fn new(io: S, name: &str, mtu: usize) -> Self {
        Self {
            io,
            name: name.to_string(),
            mtu,
        }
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
        let mut len_buf = [0u8; 4];
        let result = (|| -> std::io::Result<Vec<u8>> {
            self.io.read_exact(&mut len_buf)?;
            let len = u32::from_le_bytes(len_buf) as usize;
            if len > MAX_SERIAL_FRAME {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "frame too large",
                ));
            }
            let mut payload = vec![0u8; len];
            self.io.read_exact(&mut payload)?;
            Ok(payload)
        })();
        match result {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(TransportError::Io(e.to_string())),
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
            Ok(Self {
                port: Box::new(port),
            })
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
}
