// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `color::indexed`, `color::separation` and
// `color::device_n` at upstream commit abc33a272 by Laurenz Stampfl and the
// hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md); the colours
// mapped into their base's or alternate's source space instead of RGB,
// and their components held from nought to one, are atomos's own.

//! The special spaces that map their colours into another (ISO 32000-2
//! section 8.6.6): `Indexed`, whose colours are entries of a table of its
//! base's colours, and `Separation` and `DeviceN`, whose tints a function
//! carries into their alternate space.

use std::sync::Arc;

use atomos_budget::Budget;
use atomos_paint::list::colour::{Colour, ColourSpace, Mapping};

use crate::function::Function;

/// `Indexed` (section 8.6.6.3): an index from nought to `hival`, held from
/// nought to one, into a table of the base space's colours, each
/// component a byte over the base's range.
#[derive(Debug, Clone)]
pub(crate) struct Indexed {
    base: ColourSpace,
    hival: u8,
    lookup: Arc<[u8]>,
}

impl Indexed {
    /// The space of `hival + 1` colours of `base`, `lookup` holding each
    /// colour's components in turn; entries the table is too short for
    /// are black.
    pub(crate) fn new(base: ColourSpace, hival: u8, lookup: Vec<u8>) -> Self {
        Self {
            base,
            hival,
            lookup: Arc::from(lookup),
        }
    }

    /// The largest index.
    pub(crate) fn hival(&self) -> u8 {
        self.hival
    }
}

impl Mapping for Indexed {
    fn components(&self) -> usize {
        1
    }

    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "an index rounded from a value held to nought and hival, which a usize holds"
    )]
    fn mapped(&self, components: &[f32]) -> Colour {
        let value = components.first().copied().unwrap_or(0.0);
        let value = if value.is_nan() {
            0.0
        } else {
            value.clamp(0.0, 1.0)
        };
        let index = (value * f32::from(self.hival)).round() as usize;
        let width = self.base.components();
        let entry: Vec<f32> = (0..width)
            .map(|component| {
                index
                    .checked_mul(width)
                    .and_then(|start| start.checked_add(component))
                    .and_then(|place| self.lookup.get(place))
                    .map_or(0.0, |byte| f32::from(*byte) / 255.0)
            })
            .collect();
        Colour {
            space: self.base.clone(),
            components: Arc::from(entry),
            alpha: 1.0,
        }
    }
}

/// A `Separation` or `DeviceN` space (sections 8.6.6.4 and 8.6.6.5): its
/// tints, each from nought to one, carried by the tint transform into
/// the alternate space, whose components the transform gives in their
/// ranges.
#[derive(Debug, Clone)]
pub(crate) struct Tint {
    components: usize,
    alternate: ColourSpace,
    ranges: Arc<[(f32, f32)]>,
    function: Function,
    budget: Budget,
}

impl Tint {
    /// The space of `components` tints carried by `function` into
    /// `alternate`, whose components range over `ranges`, evaluated on
    /// `budget`.
    pub(crate) fn new(
        components: usize,
        alternate: ColourSpace,
        ranges: Arc<[(f32, f32)]>,
        function: Function,
        budget: Budget,
    ) -> Self {
        Self {
            components,
            alternate,
            ranges,
            function,
            budget,
        }
    }
}

impl Mapping for Tint {
    fn components(&self) -> usize {
        self.components
    }

    /// The tints carried into the alternate space; a transform that fails
    /// -- its budget spent, its program in error -- gives the alternate's
    /// components nought, as a tint transform without a result has none
    /// (the failure was the program's, PostScript Language Reference
    /// section 3.11).
    fn mapped(&self, components: &[f32]) -> Colour {
        let mut output = vec![0.0; self.alternate.components()];
        if self
            .function
            .evaluate(
                &components[..components.len().min(self.components)],
                &mut output,
                &self.budget,
            )
            .is_err()
        {
            output.fill(0.0);
        }
        for (value, (low, high)) in output.iter_mut().zip(self.ranges.iter()) {
            let span = high - low;
            *value = if span > 0.0 {
                (*value - low) / span
            } else {
                0.0
            };
        }
        Colour {
            space: self.alternate.clone(),
            components: Arc::from(output),
            alpha: 1.0,
        }
    }
}
