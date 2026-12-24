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
        if local.is_ipv4() != peer.is_ipv4() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("udp local {local} and peer {peer} must use the same address family"),
            ));
        }
        let socket = UdpSocket::bind(local).await?;
        socket.set_broadcast(true)?;
        Ok(Self {
            socket,
            peer,
            name: name.to_string(),
            mtu,
            recv_buf: vec![0u8; mtu.saturating_add(1)],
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
        loop {
            let (n, _) = self
                .socket
                .recv_from(&mut self.recv_buf)
                .await
                .map_err(|e| TransportError::Io(e.to_string()))?;
            // recv_buf is mtu + 1 so any datagram larger than mtu reports n > mtu (never
            // silently truncated into a shorter valid envelope prefix). Drop and keep receiving.
            if n > self.mtu {
                continue;
            }
            return Ok(Some(self.recv_buf[..n].to_vec()));
        }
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

#[cfg(test)]
mod wave5_tests {
    use super::*;

    #[tokio::test]
    async fn oversize_datagram_dropped_not_truncated_into_valid_prefix() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = probe.local_addr().unwrap();
        drop(probe);

        let mut tr = UdpTransport::bind("rx", target_addr, peer_addr, 256)
            .await
            .unwrap();
        let raw_sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let oversize = vec![0xABu8; 306];
        raw_sender.send_to(&oversize, target_addr).await.unwrap();
        let got_oversize =
            tokio::time::timeout(std::time::Duration::from_millis(200), tr.recv()).await;
        assert!(
            got_oversize.is_err(),
            "oversize datagram must be dropped inside recv, not returned truncated"
        );

        let good = vec![0x42u8; 200];
        raw_sender.send_to(&good, target_addr).await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), tr.recv())
            .await
            .expect("good datagram received")
            .unwrap()
            .unwrap();
        assert_eq!(got, good);
    }
}

#[cfg(test)]
mod wave5_trunc_security_test {
    use super::*;
    use telegnosis_protocol::{build_message, now_ms, Identity, MessageType};

    #[tokio::test]
    async fn appending_tail_to_mtu_sized_signed_envelope_never_accepted() {
        let id = Identity::generate();
        let wire = build_message(
            MessageType::Text,
            vec![0x41u8; 70],
            &id,
            None,
            0,
            60_000,
            1,
            now_ms(),
        )
        .unwrap()
        .to_wire_bytes();
        assert_eq!(wire.len(), 256);
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = probe.local_addr().unwrap();
        drop(probe);
        let mut tr = UdpTransport::bind("t", target, target, 256).await.unwrap();
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram = wire.clone();
        datagram.extend_from_slice(&[0x5Au8; 50]);
        assert!(telegnosis_protocol::decode_envelope(&datagram).is_err());
        sender.send_to(&datagram, target).await.unwrap();
        let res = tokio::time::timeout(std::time::Duration::from_millis(200), tr.recv()).await;
        assert!(
            res.is_err(),
            "truncation attack datagram must not yield envelope prefix"
        );
    }
}

#[cfg(test)]
mod udp_wave9_tests {
    use super::*;

    #[tokio::test]
    async fn udp_rejects_mixed_family_and_enables_broadcast_option() {
        let err = UdpTransport::bind(
            "mixed",
            "0.0.0.0:0".parse().unwrap(),
            "[::1]:9999".parse().unwrap(),
            256,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let t = UdpTransport::bind(
            "bcast",
            "0.0.0.0:0".parse().unwrap(),
            "255.255.255.255:9999".parse().unwrap(),
            256,
        )
        .await
        .unwrap();
        assert!(t.socket.broadcast().unwrap());
    }
}
