//! Deterministic hidden-weight synthesis from a seed + sampler.
//!
//! Semantics (documented in docs/protocol.md section 2):
//! - c = (cx, cy) from the seed is the dynamics parameter.
//! - Each sample point z = (x, y) is used as the initial value w_0.
//! - Recurrence: w_{n+1} = w_n^2 + c, iterated for up to MAX_ITERATIONS times.
//! - Weight = escape_iteration_count / MAX_ITERATIONS (bounded to [0, 1]).
//! - Quantized to u8 in [0, 255].
//!
//! This is a deterministic SYNTHESIS of hidden weights for protocol/testing
//! purposes. A 24-byte seed does not by itself encode a trained model,
//! readout, vocabulary, or shared semantic understanding.

use crate::sampler::{Sampler, SamplerKind};
use crate::seed::Seed;

pub const MAX_ITERATIONS: usize = 64;

/// Result of synthesis, before quantization.
#[derive(Clone, Debug, PartialEq)]
pub struct WeightStats {
    pub weights: Vec<f64>,
    pub quantized: Vec<u8>,
    pub digest: u64,
    pub sampler: SamplerKind,
    pub count: usize,
}

/// Deterministic synthesis. Pure function of (seed, sampler).
pub fn synthesize_weights(seed: &Seed, sampler: &impl Sampler) -> WeightStats {
    let points = sampler.points(seed.level);
    let c_re = seed.cx;
    let c_im = seed.cy;
    let mut weights = Vec::with_capacity(points.len());
    for p in &points {
        // w_0 = p (complex)
        let mut wr = p.x;
        let mut wi = p.y;
        let mut escape = MAX_ITERATIONS;
        for n in 0..MAX_ITERATIONS {
            let w2_re = wr * wr - wi * wi;
            let w2_im = 2.0 * wr * wi;
            wr = w2_re + c_re;
            wi = w2_im + c_im;
            if wr * wr + wi * wi > 4.0 {
                escape = n + 1;
                break;
            }
        }
        weights.push(escape as f64 / MAX_ITERATIONS as f64);
    }
    let quantized: Vec<u8> = weights.iter().map(|&w| (w * 255.0).round() as u8).collect();
    let digest = fnv1a_64(&quantized, seed, sampler.kind());
    WeightStats {
        weights,
        quantized,
        digest,
        sampler: sampler.kind(),
        count: points.len(),
    }
}

/// Non-cryptographic FNV-1a 64-bit digest over `seed_bytes (24) || sampler_discriminant (0..=3) || quantized`.
/// Used for test vectors and cross-node consistency checks. NOT a security primitive.
pub fn fnv1a_64(quantized: &[u8], seed: &Seed, sampler: SamplerKind) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let mix = |h: &mut u64, b: u8| {
        *h ^= b as u64;
        *h = h.wrapping_mul(0x100000001b3);
    };
    for &b in seed.to_bytes().iter() {
        mix(&mut h, b);
    }
    mix(&mut h, sampler as u8);
    for &b in quantized {
        mix(&mut h, b);
    }
    h
}

/// Quantized readout bundle (the optional INT8 readout payload).
#[derive(Clone, Debug, PartialEq)]
pub struct QuantizedWeights {
    pub values: Vec<u8>,
    pub count: usize,
    pub sampler: SamplerKind,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sampler::Grid;

    #[test]
    fn deterministic_across_calls() {
        let s = Seed::new(0.285, 0.01, 1.0).unwrap();
        let g = Grid::new(SamplerKind::VogelSpiral, 16);
        let a = synthesize_weights(&s, &g);
        let b = synthesize_weights(&s, &g);
        assert_eq!(a.weights, b.weights);
        assert_eq!(a.quantized, b.quantized);
        assert_eq!(a.digest, b.digest);
    }

    #[test]
    fn digest_is_stable_for_golden_input() {
        let s = Seed::new(0.285, 0.01, 1.0).unwrap();
        let g = Grid::new(SamplerKind::RuleOfThirds, 0);
        let stats = synthesize_weights(&s, &g);
        // Exact digest recorded at introduction time; verified by golden test.
        assert_eq!(stats.count, 9);
        assert_eq!(stats.digest, GOLDEN_DIGEST_RULE_OF_THIRDS);
    }

    const GOLDEN_DIGEST_RULE_OF_THIRDS: u64 = 10874495821538535862;
}
