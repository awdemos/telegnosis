//! Transport abstraction and concrete adapters.
//!
//! The trait is non-object-safe (async fn in traits); the node and CLI use
//! generics, not trait objects. Frames are opaque byte blobs; the protocol
//! layer owns the wire format.

pub mod loopback;
pub mod lossy;
pub mod serial;
pub mod udp;

pub use loopback::{loopback_pair, loopback_pair_with_mtu, LoopbackTransport};
pub use lossy::{lossy_pair, LossyConfig, LossySimulator};
pub use serial::{FakeModem, SerialIo, SerialTransport};
pub use udp::UdpTransport;

use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq)]
pub enum TransportError {
    #[error("transport closed")]
    Closed,
    #[error("connection refused: {0}")]
    Refused(String),
    #[error("i/o error: {0}")]
    Io(String),
    #[error("not available: {0}")]
    Unavailable(String),
    #[error("link down")]
    LinkDown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkStatus {
    Up,
    Degraded,
    Down,
}

#[derive(Clone, Debug)]
pub struct TransportInfo {
    pub name: String,
    pub mtu: usize,
    pub full_duplex: bool,
    pub unidirectional: bool,
    pub capabilities: Vec<String>,
}

#[allow(async_fn_in_trait)]
pub trait Transport: Send {
    fn info(&self) -> TransportInfo;
    fn status(&self) -> LinkStatus;
    async fn mtu(&self) -> usize;
    async fn send(&mut self, frame: &[u8]) -> Result<(), TransportError>;
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError>;
}

pub const DEFAULT_MTU: usize = 256;

pub fn default_mtu_for(kind: &str) -> usize {
    match kind {
        "loopback" => 512,
        "udp" => 512,
        "serial" => 256,
        "lossy" => 256,
        _ => DEFAULT_MTU,
    }
}

pub fn describe(info: &TransportInfo) -> String {
    format!(
        "{} (mtu={}, duplex={}, capabilities=[{}])",
        info.name,
        info.mtu,
        if info.full_duplex { "full" } else { "half" },
        info.capabilities.join(",")
    )
}

pub fn ms(d: Duration) -> u64 {
    d.as_millis() as u64
}
