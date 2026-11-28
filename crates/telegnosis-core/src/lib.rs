//! Fractal Neural Synthesis (FNS) core: seeds, samplers, deterministic synthesis.
//!
//! No external dependencies. Intended to be no_std-compatible in principle;
//! uses std for `Vec`/formatting. Floating-point determinism is specified
//! per IEEE 754 semantics on the platform; we do not claim cross-platform
//! bit-identical results (see docs/protocol.md).

pub mod sampler;
pub mod seed;
pub mod synthesize;

pub use sampler::{Sampler, SamplerKind};
pub use seed::Seed;
pub use synthesize::{synthesize_weights, QuantizedWeights, WeightStats};
