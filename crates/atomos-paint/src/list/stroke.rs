// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The pen a path is stroked with (ISO 32000-2 §8.4.3): its width, the
//! joins and caps of its segments, its dash and its miter limit.

/// How a stroke's segments meet (§8.4.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Join {
    /// Extended to a point, within the miter limit.
    #[default]
    Miter,
    /// Rounded.
    Round,
    /// Cut off.
    Bevel,
}

/// How a stroke's open ends are drawn (§8.4.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Cap {
    /// Squared off at the end.
    #[default]
    Butt,
    /// Rounded.
    Round,
    /// Squared off half the width past the end.
    Square,
}

/// A stroke's pen. A record.
#[derive(Debug, Clone, PartialEq)]
pub struct Stroke {
    /// The line's width, in the item's space; nought is the thinnest line
    /// the device draws.
    pub width: f64,
    /// How segments meet.
    pub join: Join,
    /// How open ends are drawn.
    pub cap: Cap,
    /// The ratio of a miter's length to the width beyond which it is
    /// beveled.
    pub miter_limit: f64,
    /// The dash's lengths, on and off in turn, and its phase; none for a
    /// solid line.
    pub dash: Option<(Vec<f64>, f64)>,
}

impl Default for Stroke {
    fn default() -> Self {
        Self {
            width: 1.0,
            join: Join::Miter,
            cap: Cap::Butt,
            miter_limit: 10.0,
            dash: None,
        }
    }
}

impl Stroke {
    /// How far past its path a stroke can mark, in the item's space: half
    /// its width, times the miter limit where joins are mitered, at least
    /// half a square's diagonal for square caps.
    #[must_use]
    pub fn reach(&self) -> f64 {
        let half = self.width.abs() / 2.0;
        let join = match self.join {
            Join::Miter => self.miter_limit.max(1.0),
            Join::Round | Join::Bevel => 1.0,
        };
        let cap = match self.cap {
            Cap::Square => std::f64::consts::SQRT_2,
            Cap::Butt | Cap::Round => 1.0,
        };
        half * join.max(cap)
    }
}
