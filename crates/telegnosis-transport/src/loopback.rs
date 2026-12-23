//! In-process loopback transport pair (no real hardware).

use tokio::sync::mpsc;

use crate::{LinkStatus, Transport, TransportError, TransportInfo};

pub struct LoopbackTransport {
    name: String,
    mtu: usize,
    peer_tx: mpsc::UnboundedSender<Vec<u8>>,
    self_rx: mpsc::UnboundedReceiver<Vec<u8>>,
}

pub fn loopback_pair(a_name: &str, b_name: &str) -> (LoopbackTransport, LoopbackTransport) {
    loopback_pair_with_mtu(a_name, b_name, 512)
}

pub fn loopback_pair_with_mtu(
    a_name: &str,
    b_name: &str,
    mtu: usize,
) -> (LoopbackTransport, LoopbackTransport) {
    let mtu = mtu.max(1);
    let (tx_a_to_b, rx_b) = mpsc::unbounded_channel();
    let (tx_b_to_a, rx_a) = mpsc::unbounded_channel();
    (
        LoopbackTransport {
            name: a_name.to_string(),
            mtu,
            peer_tx: tx_a_to_b,
            self_rx: rx_a,
        },
        LoopbackTransport {
            name: b_name.to_string(),
            mtu,
            peer_tx: tx_b_to_a,
            self_rx: rx_b,
        },
    )
}

impl Transport for LoopbackTransport {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: self.name.clone(),
            mtu: self.mtu,
            full_duplex: true,
            unidirectional: false,
            capabilities: vec!["loopback".into(), "duplex".into()],
        }
    }

    fn status(&self) -> LinkStatus {
        LinkStatus::Up
    }

    async fn mtu(&self) -> usize {
        self.mtu
    }

    async fn send(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        self.peer_tx
            .send(frame.to_vec())
            .map_err(|_| TransportError::Closed)?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        match self.self_rx.recv().await {
            Some(bytes) => Ok(Some(bytes)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loopback_delivers_frame() {
        let (mut a, mut b) = loopback_pair("a", "b");
        a.send(b"hello").await.unwrap();
        let got = b.recv().await.unwrap().unwrap();
        assert_eq!(got, b"hello");
    }

    #[tokio::test]
    async fn loopback_bidirectional() {
        let (mut a, mut b) = loopback_pair("a", "b");
        a.send(b"a->b").await.unwrap();
        b.send(b"b->a").await.unwrap();
        assert_eq!(b.recv().await.unwrap().unwrap(), b"a->b");
        assert_eq!(a.recv().await.unwrap().unwrap(), b"b->a");
    }

    #[tokio::test]
    async fn loopback_with_mtu_reports_configured_mtu() {
        let (a, b) = loopback_pair_with_mtu("a", "b", 300);
        assert_eq!(a.info().mtu, 300);
        assert_eq!(b.info().mtu, 300);
        assert_eq!(a.mtu().await, 300);
        assert_eq!(b.mtu().await, 300);
    }
}
