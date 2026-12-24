//! Configurable lossy-link simulator.
//!
//! Simulates latency, jitter, packet loss, duplication, corruption, reordering
//! (delay-based), MTU limits, and intermittent availability. Deliveries use
//! `tokio::time` monotonic deadlines, so virtual-time tests and real time both work.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::time::Instant;

use crate::{LinkStatus, Transport, TransportError, TransportInfo};

const MAX_PENDING_DELIVERIES: usize = 16_384;
const MAX_PENDING_BYTES: usize = 64 * 1024 * 1024;

/// Simulator configuration. Probabilities are fractions `0.0..=1.0` (historical
/// field suffix `_pct` refers to percent-like naming, values are fractions).
#[derive(Clone, Debug)]
pub struct LossyConfig {
    /// Mean delivery latency, ms.
    pub latency_ms: u64,
    /// Uniform jitter added, ms (0..=jitter_ms).
    pub jitter_ms: u64,
    /// Fraction `0.0..=1.0` of frames dropped.
    pub loss_pct: f32,
    /// Fraction `0.0..=1.0` of frames duplicated.
    pub duplicate_pct: f32,
    /// Fraction `0.0..=1.0` of frames corrupted.
    pub corrupt_pct: f32,
    /// Fraction `0.0..=1.0` of frames given extra delay.
    pub reorder_pct: f32,
    /// Max frame bytes allowed through this link.
    pub mtu: usize,
    /// RNG seed (deterministic when set).
    pub seed: u64,
}

impl Default for LossyConfig {
    fn default() -> Self {
        Self::mild()
    }
}

impl LossyConfig {
    /// Mild profile: ~5% loss, small jitter.
    pub fn mild() -> Self {
        Self {
            latency_ms: 5,
            jitter_ms: 5,
            loss_pct: 0.05,
            duplicate_pct: 0.02,
            corrupt_pct: 0.02,
            reorder_pct: 0.10,
            mtu: 256,
            seed: 0xF1C7E41,
        }
    }
    /// Harsh profile: ~40% loss, heavier jitter, for FEC/retry testing.
    pub fn harsh() -> Self {
        Self {
            latency_ms: 8,
            jitter_ms: 18,
            loss_pct: 0.40,
            duplicate_pct: 0.08,
            corrupt_pct: 0.10,
            reorder_pct: 0.20,
            mtu: 128,
            seed: 0xDEADBEEF,
        }
    }
    /// Disabled loss, just latency+jitter, for functional tests.
    pub fn clean() -> Self {
        Self {
            latency_ms: 1,
            jitter_ms: 1,
            loss_pct: 0.0,
            duplicate_pct: 0.0,
            corrupt_pct: 0.0,
            reorder_pct: 0.0,
            mtu: 512,
            seed: 0,
        }
    }
}

struct Delivery {
    at: Instant,
    bytes: Vec<u8>,
}

struct PendingQueue {
    frames: Vec<Delivery>,
    bytes: usize,
}

impl PendingQueue {
    fn new() -> Self {
        Self {
            frames: Vec::new(),
            bytes: 0,
        }
    }

    fn clear(&mut self) {
        self.frames.clear();
        self.bytes = 0;
    }

    /// Push into bounded link buffer; overflow drops newest frame (congestion loss).
    fn push_bounded(&mut self, d: Delivery) {
        if self.frames.len() >= MAX_PENDING_DELIVERIES
            || self.bytes.saturating_add(d.bytes.len()) > MAX_PENDING_BYTES
        {
            return;
        }
        self.bytes += d.bytes.len();
        self.frames.push(d);
    }
}

struct LinkState {
    online: AtomicBool,
    a_to_b: Arc<Mutex<PendingQueue>>,
    b_to_a: Arc<Mutex<PendingQueue>>,
}

pub struct LossySimulator {
    name: String,
    config: LossyConfig,
    state: Arc<LinkState>,
    /// queue that feeds THIS side's recv (peer-to-me)
    inbound: Arc<Mutex<PendingQueue>>,
    /// queue that THIS side writes into (me-to-peer)
    outbound: Arc<Mutex<PendingQueue>>,
    self_alive: Arc<AtomicBool>,
    peer_alive: Arc<AtomicBool>,
    rng: StdRng,
}

impl Drop for LossySimulator {
    fn drop(&mut self) {
        self.self_alive.store(false, Ordering::SeqCst);
        self.inbound.lock().unwrap().clear();
    }
}

pub fn lossy_pair(
    a_name: &str,
    b_name: &str,
    config: LossyConfig,
) -> (LossySimulator, LossySimulator) {
    let a_alive = Arc::new(AtomicBool::new(true));
    let b_alive = Arc::new(AtomicBool::new(true));
    let state = Arc::new(LinkState {
        online: AtomicBool::new(true),
        a_to_b: Arc::new(Mutex::new(PendingQueue::new())),
        b_to_a: Arc::new(Mutex::new(PendingQueue::new())),
    });
    let mk = |name: &str,
              inbound: Arc<Mutex<PendingQueue>>,
              outbound: Arc<Mutex<PendingQueue>>,
              seed: u64,
              self_alive: Arc<AtomicBool>,
              peer_alive: Arc<AtomicBool>| {
        LossySimulator {
            name: name.to_string(),
            config: config.clone(),
            state: state.clone(),
            inbound,
            outbound,
            self_alive,
            peer_alive,
            rng: StdRng::seed_from_u64(seed),
        }
    };
    (
        mk(
            a_name,
            state.b_to_a.clone(),
            state.a_to_b.clone(),
            config.seed ^ 0xA11CE,
            a_alive.clone(),
            b_alive.clone(),
        ),
        mk(
            b_name,
            state.a_to_b.clone(),
            state.b_to_a.clone(),
            config.seed ^ 0xB0B,
            b_alive,
            a_alive,
        ),
    )
}

impl LossySimulator {
    /// Manually toggle link availability.
    pub fn set_online(&self, online: bool) {
        self.state.online.store(online, Ordering::Relaxed);
    }

    pub fn is_online(&self) -> bool {
        self.state.online.load(Ordering::Relaxed)
    }

    /// Drop all pending deliveries in both directions (hostile/test helper).
    pub fn clear_pending(&self) {
        self.inbound.lock().unwrap().clear();
        self.outbound.lock().unwrap().clear();
    }
}

impl Transport for LossySimulator {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: self.name.clone(),
            mtu: self.config.mtu,
            full_duplex: true,
            unidirectional: false,
            capabilities: vec!["simulated".into(), "duplex".into()],
        }
    }

    fn status(&self) -> LinkStatus {
        if !self.state.online.load(Ordering::Relaxed) || !self.peer_alive.load(Ordering::SeqCst) {
            LinkStatus::Down
        } else {
            LinkStatus::Up
        }
    }

    async fn mtu(&self) -> usize {
        self.config.mtu
    }

    async fn send(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if !self.state.online.load(Ordering::Relaxed) {
            return Err(TransportError::LinkDown);
        }
        if !self.peer_alive.load(Ordering::SeqCst) {
            return Err(TransportError::Closed);
        }
        if frame.len() > self.config.mtu {
            return Err(TransportError::Unavailable(format!(
                "frame {}B exceeds mtu {}B",
                frame.len(),
                self.config.mtu
            )));
        }
        let prob = |p: f32| {
            if p.is_finite() {
                p.clamp(0.0, 1.0)
            } else {
                0.0
            }
        };
        if self.rng.random::<f32>() < prob(self.config.loss_pct) {
            return Ok(()); // silently dropped
        }
        let copies = if self.rng.random::<f32>() < prob(self.config.duplicate_pct) {
            2
        } else {
            1
        };
        let jitter_cap = self.config.jitter_ms.min(60_000);
        let base_latency = self.config.latency_ms.min(86_400_000);
        let mut deliveries = Vec::with_capacity(copies);
        for _ in 0..copies {
            let mut bytes = frame.to_vec();
            if self.rng.random::<f32>() < prob(self.config.corrupt_pct) && !bytes.is_empty() {
                let idx = self.rng.random_range(0..bytes.len());
                bytes[idx] ^= 0xFF;
            }
            let jitter = if jitter_cap == 0 {
                0
            } else {
                self.rng.random_range(0..=jitter_cap)
            };
            let latency = base_latency.saturating_add(jitter);
            let extra = if self.rng.random::<f32>() < prob(self.config.reorder_pct) {
                self.rng.random_range(1..=jitter_cap.max(1))
            } else {
                0
            };
            let total_ms = latency.saturating_add(extra).min(86_400_000);
            let at = Instant::now() + Duration::from_millis(total_ms);
            deliveries.push(Delivery { at, bytes });
        }
        {
            let mut q = self.outbound.lock().unwrap();
            for d in deliveries {
                q.push_bounded(d);
            }
        }
        tokio::task::yield_now().await;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        loop {
            let due = {
                let mut q = self.inbound.lock().unwrap();
                let now = Instant::now();
                let pos = q.frames.iter().position(|d| d.at <= now);
                pos.map(|i| {
                    let d = q.frames.remove(i);
                    q.bytes = q.bytes.saturating_sub(d.bytes.len());
                    d.bytes
                })
            };
            if let Some(bytes) = due {
                return Ok(Some(bytes));
            }
            if !self.peer_alive.load(Ordering::SeqCst) {
                return Ok(None);
            }
            let wait = {
                let q = self.inbound.lock().unwrap();
                let now = Instant::now();
                let next = q.frames.iter().map(|d| d.at).min();
                match next {
                    Some(t) if t > now => t - now,
                    _ => Duration::from_millis(2),
                }
            };
            tokio::time::sleep(wait.min(Duration::from_millis(50))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn clean_simulator_delivers() {
        let (mut a, mut b) = lossy_pair("a", "b", LossyConfig::clean());
        a.send(b"ping").await.unwrap();
        let got = b.recv().await.unwrap().unwrap();
        assert_eq!(got, b"ping");
    }

    #[tokio::test]
    async fn down_link_refuses_send() {
        let (a, _b) = lossy_pair("a", "b", LossyConfig::clean());
        a.set_online(false);
        let mut a = a;
        let err = a.send(b"ping").await.unwrap_err();
        assert!(matches!(err, TransportError::LinkDown));
    }

    #[tokio::test]
    async fn oversize_frame_rejected() {
        let (mut a, _b) = lossy_pair("a", "b", LossyConfig::mild());
        let big = vec![0u8; 10000];
        let err = a.send(&big).await.unwrap_err();
        assert!(matches!(err, TransportError::Unavailable(_)));
    }

    #[tokio::test]
    async fn peer_drop_closes_link_send_and_recv() {
        let (mut a, b) = lossy_pair("a", "b", LossyConfig::clean());
        drop(b);
        assert!(matches!(
            a.send(b"after-drop").await,
            Err(TransportError::Closed)
        ));
        let got = tokio::time::timeout(Duration::from_millis(200), a.recv())
            .await
            .expect("recv must terminate after peer drop")
            .unwrap();
        assert_eq!(got, None);
        assert_eq!(a.status(), LinkStatus::Down);
    }

    #[tokio::test]
    async fn clear_pending_drops_both_outbound_and_inbound() {
        let cfg = LossyConfig {
            latency_ms: 30,
            ..LossyConfig::clean()
        };
        let (mut a, mut b) = lossy_pair("a", "b", cfg);
        a.send(b"stuck").await.unwrap();
        a.clear_pending();
        let timed_out = tokio::time::timeout(Duration::from_millis(100), b.recv())
            .await
            .is_err();
        assert!(
            timed_out,
            "no queued frame should be delivered after clear_pending"
        );
    }

    #[tokio::test]
    async fn bounded_pending_queue_drops_overflow_without_unbounded_memory() {
        let cfg = LossyConfig {
            latency_ms: 86_400_000,
            loss_pct: 0.0,
            ..LossyConfig::clean()
        };
        let (mut a, _b) = lossy_pair("a", "b", cfg);
        for _ in 0..(MAX_PENDING_DELIVERIES + 100) {
            a.send(&[1u8; 256]).await.unwrap();
        }
        let q = a.outbound.lock().unwrap();
        assert!(q.frames.len() <= MAX_PENDING_DELIVERIES);
        assert!(q.bytes <= MAX_PENDING_BYTES);
    }

    #[tokio::test]
    async fn tokio_deadlines_deliver_after_latency() {
        let cfg = LossyConfig {
            latency_ms: 15,
            jitter_ms: 0,
            loss_pct: 0.0,
            ..LossyConfig::clean()
        };
        let (mut a, mut b) = lossy_pair("a", "b", cfg);
        a.send(b"monotonic").await.unwrap();
        let got = tokio::time::timeout(Duration::from_millis(1_000), b.recv()).await;
        assert!(matches!(got, Ok(Ok(Some(_)))));
    }
}
