//! Configurable lossy-link simulator.
//!
//! Simulates latency, jitter, packet loss, duplication, corruption, reordering
//! (delay-based), MTU limits, and intermittent availability. Deliveries are
//! real-time and asynchronous, so the simulator exercises the same async code
//! paths as a real link.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::{LinkStatus, Transport, TransportError, TransportInfo};

/// Simulator configuration. Fractions (0.0..=1.0).
#[derive(Clone, Debug)]
pub struct LossyConfig {
    /// Mean delivery latency, ms.
    pub latency_ms: u64,
    /// Uniform jitter added, ms (0..=jitter_ms).
    pub jitter_ms: u64,
    /// Probability of dropping a frame.
    pub loss_pct: f32,
    /// Probability of delivering a frame twice.
    pub duplicate_pct: f32,
    /// Probability of flipping a byte.
    pub corrupt_pct: f32,
    /// Probability of adding an extra delay (reorder-like).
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
    frames: Vec<Delivery>, // unordered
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
    rng: StdRng,
}

pub fn lossy_pair(
    a_name: &str,
    b_name: &str,
    config: LossyConfig,
) -> (LossySimulator, LossySimulator) {
    let state = Arc::new(LinkState {
        online: AtomicBool::new(true),
        a_to_b: Arc::new(Mutex::new(PendingQueue { frames: Vec::new() })),
        b_to_a: Arc::new(Mutex::new(PendingQueue { frames: Vec::new() })),
    });
    let mk = |name: &str,
              inbound: Arc<Mutex<PendingQueue>>,
              outbound: Arc<Mutex<PendingQueue>>,
              seed: u64| {
        LossySimulator {
            name: name.to_string(),
            config: config.clone(),
            state: state.clone(),
            inbound,
            outbound,
            rng: StdRng::seed_from_u64(seed),
        }
    };
    (
        mk(
            a_name,
            state.b_to_a.clone(),
            state.a_to_b.clone(),
            config.seed ^ 0xA11CE,
        ),
        mk(
            b_name,
            state.a_to_b.clone(),
            state.b_to_a.clone(),
            config.seed ^ 0xB0B,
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

    /// Drop all pending deliveries (hostile/test helper).
    pub fn clear_pending(&self) {
        self.inbound.lock().unwrap().frames.clear();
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
        if !self.state.online.load(Ordering::Relaxed) {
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
        // loss
        if self.rng.random::<f32>() < prob(self.config.loss_pct) {
            return Ok(()); // silently dropped
        }
        // duplicate
        let copies = if self.rng.random::<f32>() < prob(self.config.duplicate_pct) {
            2
        } else {
            1
        };
        let jitter_cap = self.config.jitter_ms.min(60_000);
        let base_latency = self.config.latency_ms.min(86_400_000);
        for _ in 0..copies {
            let mut bytes = frame.to_vec();
            // corruption
            if self.rng.random::<f32>() < prob(self.config.corrupt_pct) && !bytes.is_empty() {
                let idx = self.rng.random_range(0..bytes.len());
                bytes[idx] ^= 0xFF;
            }
            // latency + jitter (saturating so extreme configs never panic)
            let jitter = if jitter_cap == 0 {
                0
            } else {
                self.rng.random_range(0..=jitter_cap)
            };
            let latency = base_latency.saturating_add(jitter);
            // reorder: extra delay for some frames
            let extra = if self.rng.random::<f32>() < prob(self.config.reorder_pct) {
                self.rng.random_range(1..=jitter_cap.max(1))
            } else {
                0
            };
            let total_ms = latency.saturating_add(extra).min(86_400_000);
            let at = Instant::now()
                .checked_add(Duration::from_millis(total_ms))
                .unwrap_or_else(Instant::now);
            self.outbound
                .lock()
                .unwrap()
                .frames
                .push(Delivery { at, bytes });
        }
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        loop {
            // find the earliest due delivery
            let due = {
                let mut q = self.inbound.lock().unwrap();
                let now = Instant::now();
                let mut best: Option<usize> = None;
                for (i, d) in q.frames.iter().enumerate() {
                    if d.at <= now {
                        best = Some(i);
                        break;
                    }
                }
                if let Some(i) = best {
                    let d = q.frames.remove(i);
                    Some(d.bytes)
                } else {
                    None
                }
            };
            if let Some(bytes) = due {
                return Ok(Some(bytes));
            }
            // wait until the next pending delivery or a small tick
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
}
