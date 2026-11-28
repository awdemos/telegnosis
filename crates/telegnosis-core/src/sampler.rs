//! Sampling geometries over the seed aperture window.

/// Sampling geometries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SamplerKind {
    /// n x n grid.
    CartesianGrid,
    /// 3 x 3 rule-of-thirds aperture (9 points).
    RuleOfThirds,
    /// Golden-angle Vogel spiral (N points).
    VogelSpiral,
    /// 120-degree tripod with k arms (N = 3 * k points) using 120-degree rotational symmetry.
    HarmonicTripod,
}

impl SamplerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SamplerKind::CartesianGrid => "cartesian-grid",
            SamplerKind::RuleOfThirds => "rule-of-thirds",
            SamplerKind::VogelSpiral => "vogel-spiral",
            SamplerKind::HarmonicTripod => "harmonic-tripod",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "cartesian-grid" | "cartesian" => Some(SamplerKind::CartesianGrid),
            "rule-of-thirds" | "rule_of_thirds" => Some(SamplerKind::RuleOfThirds),
            "vogel-spiral" | "vogel" => Some(SamplerKind::VogelSpiral),
            "harmonic-tripod" | "tripod" => Some(SamplerKind::HarmonicTripod),
            _ => None,
        }
    }
}

/// A complex sample point.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SamplePoint {
    pub x: f64,
    pub y: f64,
}

/// Trait: sampling geometry.
///
/// `aperture` is the half-extent of the sampling window (from the seed level).
pub trait Sampler {
    fn kind(&self) -> SamplerKind;
    fn count(&self) -> usize;
    fn points(&self, aperture: f64) -> Vec<SamplePoint>;
}

/// A configured sampler.
#[derive(Clone, Copy, Debug)]
pub struct Grid {
    pub kind: SamplerKind,
    pub count: usize, // n for grid, N for spiral/tripod; ignored for rule-of-thirds (always 9)
}

impl Grid {
    pub fn new(kind: SamplerKind, count: usize) -> Self {
        Grid {
            kind,
            count: count.max(1),
        }
    }
}

impl Sampler for Grid {
    fn kind(&self) -> SamplerKind {
        self.kind
    }
    fn count(&self) -> usize {
        match self.kind {
            SamplerKind::RuleOfThirds => 9,
            SamplerKind::HarmonicTripod => 3 * self.count.max(1),
            SamplerKind::CartesianGrid => self.count * self.count,
            _ => self.count,
        }
    }

    fn points(&self, aperture: f64) -> Vec<SamplePoint> {
        match self.kind {
            SamplerKind::CartesianGrid => {
                // n x n grid: count = n^2? Treat `count` as side length for grid.
                let n = self.count.max(1);
                let mut pts = Vec::new();
                for i in 0..n {
                    for j in 0..n {
                        let x = -aperture + 2.0 * aperture * (i as f64 + 0.5) / n as f64;
                        let y = -aperture + 2.0 * aperture * (j as f64 + 0.5) / n as f64;
                        pts.push(SamplePoint { x, y });
                    }
                }
                pts
            }
            SamplerKind::RuleOfThirds => {
                let mut pts = Vec::new();
                for i in 0..3 {
                    for j in 0..3 {
                        let x = -aperture + 2.0 * aperture * (i as f64 + 0.5) / 3.0;
                        let y = -aperture + 2.0 * aperture * (j as f64 + 0.5) / 3.0;
                        pts.push(SamplePoint { x, y });
                    }
                }
                pts
            }
            SamplerKind::VogelSpiral => {
                let golden_angle = 2.399963229728653; // radians
                let total = self.count;
                let mut pts = Vec::new();
                for k in 0..total {
                    let r = aperture * ((k as f64 + 0.5) / total as f64).sqrt();
                    let theta = k as f64 * golden_angle;
                    pts.push(SamplePoint {
                        x: r * theta.cos(),
                        y: r * theta.sin(),
                    });
                }
                pts
            }
            SamplerKind::HarmonicTripod => {
                // 3 arms at 0, 120, 240 deg; k points per arm at radii.
                // total = 3 * per_arm; reuse count as per_arm.
                let per_arm = self.count.max(1);
                let mut pts = Vec::new();
                for arm in 0..3 {
                    let base = arm as f64 * (2.0 * std::f64::consts::PI / 3.0);
                    for k in 0..per_arm {
                        let r = aperture * (k as f64 + 0.5) / per_arm as f64;
                        let theta = base + k as f64 * 0.35;
                        pts.push(SamplePoint {
                            x: r * theta.cos(),
                            y: r * theta.sin(),
                        });
                    }
                }
                pts
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grid_count_is_n_squared() {
        let g = Grid::new(SamplerKind::CartesianGrid, 3);
        let pts = g.points(1.0);
        assert_eq!(pts.len(), 9);
    }

    #[test]
    fn rule_of_thirds_always_nine() {
        let g = Grid::new(SamplerKind::RuleOfThirds, 7);
        let pts = g.points(1.0);
        assert_eq!(pts.len(), 9);
    }

    #[test]
    fn vogel_count_matches_requested_n() {
        let g = Grid::new(SamplerKind::VogelSpiral, 32);
        let pts = g.points(1.0);
        assert_eq!(pts.len(), 32);
        // radius increases monotonically on average
        let r0 = (pts[0].x.powi(2) + pts[0].y.powi(2)).sqrt();
        let r1 = (pts[31].x.powi(2) + pts[31].y.powi(2)).sqrt();
        assert!(r1 > r0);
    }

    #[test]
    fn tripod_has_threefold_symmetry() {
        let g = Grid::new(SamplerKind::HarmonicTripod, 4);
        let pts = g.points(1.0);
        assert_eq!(pts.len(), 12);
        // arm 0 angle ~0, arm 1 ~120deg, arm 2 ~240deg
        let ang0 = pts[0].y.atan2(pts[0].x).abs();
        let ang1 = pts[4].y.atan2(pts[4].x).abs();
        let ang2 = pts[8].y.atan2(pts[8].x).abs();
        assert!(ang0 < 0.5);
        assert!((ang1 - 2.094).abs() < 0.5);
        // third arm should be ~ 2.094 from either side
        assert!(ang2 > 1.5);
    }

    #[test]
    fn deterministic_points() {
        let g = Grid::new(SamplerKind::VogelSpiral, 16);
        let p1 = g.points(0.7);
        let p2 = g.points(0.7);
        assert_eq!(p1, p2);
    }
}
