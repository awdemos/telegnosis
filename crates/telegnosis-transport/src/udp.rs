//! UDP transport for network-attached terminals (satellite uplink/downlink,
//! LAN integration testing). NOT for physical RF.

use std::net::SocketAddr;

use tokio::net::UdpSocket;

use crate::{LinkStatus, Transport, TransportError, TransportInfo};

pub struct UdpTransport {
    socket: UdpSocket,
    peer: SocketAddr,
    name: String,
    mtu: usize,
    recv_buf: Vec<u8>,
}

impl UdpTransport {
    pub async fn bind(
        name: &str,
        local: SocketAddr,
        peer: SocketAddr,
        mtu: usize,
    ) -> std::io::Result<Self> {
        if mtu == 0 || mtu > 65_507 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("udp mtu must be 1..=65507, got {mtu}"),
            ));
        }
        let socket = UdpSocket::bind(local).await?;
        Ok(Self {
            socket,
            peer,
            name: name.to_string(),
            mtu,
            recv_buf: vec![0u8; mtu],
        })
    }
}

impl Transport for UdpTransport {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: self.name.clone(),
            mtu: self.mtu,
            full_duplex: true,
            unidirectional: false,
            capabilities: vec!["udp".into(), "full-duplex".into()],
        }
    }

    fn status(&self) -> LinkStatus {
        LinkStatus::Up
    }

    async fn mtu(&self) -> usize {
        self.mtu
    }

    async fn send(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.len() > self.mtu {
            return Err(TransportError::Unavailable(format!(
                "frame {}B exceeds mtu {}B",
                frame.len(),
                self.mtu
            )));
        }
        self.socket
            .send_to(frame, self.peer)
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        let (n, _) = self
            .socket
            .recv_from(&mut self.recv_buf)
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?;
        Ok(Some(self.recv_buf[..n].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_round_trip_on_loopback() {
        let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bob_addr = bob_socket.local_addr().unwrap();

        let mut alice = UdpTransport::bind("alice", "127.0.0.1:0".parse().unwrap(), bob_addr, 512)
            .await
            .unwrap();

        alice.send(b"ping").await.unwrap();
        let mut buf = vec![0u8; 1024];
        let (n, _) = bob_socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
    }

    #[tokio::test]
    async fn udp_rejects_oversize_frame() {
        let mut alice = UdpTransport::bind(
            "alice",
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:9".parse().unwrap(),
            32,
        )
        .await
        .unwrap();
        let err = alice.send(&[0u8; 64]).await.unwrap_err();
        assert!(matches!(err, TransportError::Unavailable(_)));
    }
}
