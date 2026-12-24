//! Seed: Canonical serialization of an FNS hidden-layer seed (24 bytes).

use std::fmt;

/// An FNS hidden-layer seed: exactly 24 bytes when serialized canonically
/// (3 x f64 little-endian).
///
/// - `cx`, `cy`: the complex dynamics parameter c = cx + i*cy.
/// - `level`: aperture scale; the sampling window is centered at the origin
///   with half-extent `level` (points are sampled within [-level, level]^2).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Seed {
    pub cx: f64,
    pub cy: f64,
    pub level: f64,
}

impl Seed {
    pub const BYTES: usize = 24;
    pub const MAX_LEVEL: f64 = 16.0;
    pub const MIN_LEVEL: f64 = 0.001;

    pub fn new(cx: f64, cy: f64, level: f64) -> Result<Self, SeedError> {
        if !cx.is_finite() || !cy.is_finite() || !level.is_finite() {
            return Err(SeedError::NonFinite);
        }
        if !(Self::MIN_LEVEL..=Self::MAX_LEVEL).contains(&level) {
            return Err(SeedError::LevelOutOfRange { level });
        }
        Ok(Self {
            cx: canon_zero(cx),
            cy: canon_zero(cy),
            level,
        })
    }

    /// True when `cx`, `cy`, and `level` satisfy `Seed::new` invariants.
    pub fn is_valid(&self) -> bool {
        self.cx.is_finite()
            && self.cy.is_finite()
            && self.level.is_finite()
            && (Self::MIN_LEVEL..=Self::MAX_LEVEL).contains(&self.level)
    }

    /// Canonical 24-byte serialization (little-endian f64 triple, `-0.0` normalized).
    pub fn to_bytes(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..8].copy_from_slice(&canon_zero(self.cx).to_le_bytes());
        out[8..16].copy_from_slice(&canon_zero(self.cy).to_le_bytes());
        out[16..24].copy_from_slice(&self.level.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: [u8; 24]) -> Result<Self, SeedError> {
        let cx = f64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let cy = f64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let level = f64::from_le_bytes(bytes[16..24].try_into().unwrap());
        Self::new(cx, cy, level)
    }

    /// Compact 6-decimal display string `cx,cy,level` (lossy for general f64 values).
    pub fn to_compact_string(&self) -> String {
        format!(
            "{:.6},{:.6},{:.6}",
            canon_zero(self.cx),
            canon_zero(self.cy),
            self.level
        )
    }

    /// Exact round-trip decimal string `cx,cy,level` (`f64` shortest exact representation).
    pub fn to_exact_string(&self) -> String {
        format!(
            "{},{},{}",
            canon_zero(self.cx),
            canon_zero(self.cy),
            self.level
        )
    }

    pub fn from_compact_string(s: &str) -> Result<Self, SeedError> {
        let parts: Vec<&str> = s.split(',').collect();
        if parts.len() != 3 {
            return Err(SeedError::BadFormat);
        }
        let cx: f64 = parts[0].trim().parse().map_err(|_| SeedError::BadFormat)?;
        let cy: f64 = parts[1].trim().parse().map_err(|_| SeedError::BadFormat)?;
        let level: f64 = parts[2].trim().parse().map_err(|_| SeedError::BadFormat)?;
        Self::new(cx, cy, level)
    }
}

fn canon_zero(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SeedError {
    NonFinite,
    LevelOutOfRange { level: f64 },
    BadFormat,
}

impl fmt::Display for SeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SeedError::NonFinite => write!(f, "seed components must be finite"),
            SeedError::LevelOutOfRange { level } => {
                write!(f, "level {} out of range", level)
            }
            SeedError::BadFormat => write!(f, "expected 'cx,cy,level'"),
        }
    }
}

impl std::error::Error for SeedError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialize_is_24_bytes_and_round_trips() {
        let s = Seed::new(0.285, 0.01, 1.0).unwrap();
        let b = s.to_bytes();
        assert_eq!(b.len(), 24);
        let back = Seed::from_bytes(b).unwrap();
        assert_eq!(s, back);
    }

    #[test]
    fn bytes_layout_is_canonical_little_endian() {
        let s = Seed::new(0.0, 0.0, 1.0).unwrap();
        let b = s.to_bytes();
        assert_eq!(b[0..8], 0.0f64.to_le_bytes());
        assert_eq!(b[8..16], 0.0f64.to_le_bytes());
        assert_eq!(b[16..24], 1.0f64.to_le_bytes());
    }

    #[test]
    fn rejects_non_finite_and_out_of_range() {
        assert!(Seed::new(f64::NAN, 0.0, 1.0).is_err());
        assert!(Seed::new(0.0, 0.0, 0.0).is_err());
        assert!(Seed::new(0.0, 0.0, 100.0).is_err());
    }

    #[test]
    fn compact_string_round_trip() {
        let s = Seed::new(-0.5, 0.25, 2.0).unwrap();
        let t = s.to_compact_string();
        let back = Seed::from_compact_string(&t).unwrap();
        assert!((back.cx - -0.5).abs() < 1e-5);
        assert!((back.level - 2.0).abs() < 1e-5);
    }
}
