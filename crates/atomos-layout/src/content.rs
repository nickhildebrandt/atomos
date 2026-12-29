// SPDX-License-Identifier: Apache-2.0

//! What a leaf of the tree shows, as far as layout asks of it: how wide it
//! can be and likes to be, and how tall it is for a width. A paragraph's
//! text answers for itself (atomos-text's paragraph layout, which caches
//! its answers by text, attributes and width); a picture or an icon by its
//! size. Every leaf is height for width, as CSS's boxes and Flutter's are:
//! the desktop has no width-for-height content, so a parent never searches
//! for a width that gives a height.

use std::fmt;

/// The least and the preferred length along an axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Extent {
    /// The least length the content can be shown at.
    pub minimum: i32,
    /// The length it is shown best at, never below the minimum.
    pub natural: i32,
}

impl Extent {
    /// `minimum` and `natural`, the natural raised to the minimum where it
    /// is below it, and both raised to nothing where they are negative.
    #[must_use]
    pub fn new(minimum: i32, natural: i32) -> Self {
        let minimum = minimum.max(0);
        Self {
            minimum,
            natural: natural.max(minimum),
        }
    }

    /// The same length as both.
    #[must_use]
    pub fn exactly(length: i32) -> Self {
        Self::new(length, length)
    }
}

/// The sum of `lengths`, held at the greatest length where it would pass
/// it: lengths are logical pixels, and a sum beyond `i32::MAX` -- a
/// layout of no screen -- stays at it rather than overflowing.
pub(crate) fn total(lengths: impl IntoIterator<Item = i32>) -> i32 {
    lengths.into_iter().fold(0, i32::saturating_add)
}

/// The largest minimum and the largest natural length among `extents`:
/// nothing where there are none. The one such maximum of the crate's
/// containers -- a box's tallest child, a flow box's widest item, a
/// stack's largest page, a homogeneous grid's longest line.
pub(crate) fn largest<'a>(extents: impl IntoIterator<Item = &'a Extent>) -> Extent {
    extents
        .into_iter()
        .fold(Extent::default(), |largest, extent| {
            Extent::new(
                largest.minimum.max(extent.minimum),
                largest.natural.max(extent.natural),
            )
        })
}

/// Where the first line's baseline lies, measured down from the top, at
/// the minimum height and at the natural one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Baseline {
    /// At the minimum height.
    pub minimum: i32,
    /// At the natural height.
    pub natural: i32,
}

/// The heights of content laid out at a width, and its first baseline
/// where it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Height {
    /// The least and the preferred height.
    pub extent: Extent,
    /// The first line's baseline: text has one, a picture none.
    pub baseline: Option<Baseline>,
}

impl Height {
    /// The heights `extent`, without a baseline.
    #[must_use]
    pub fn new(extent: Extent) -> Self {
        Self {
            extent,
            baseline: None,
        }
    }

    /// The same, with its first baseline.
    #[must_use]
    pub fn with_baseline(self, baseline: Baseline) -> Self {
        Self {
            baseline: Some(baseline),
            ..self
        }
    }
}

/// The measures of a leaf's content. The answers are a pure function of
/// the content and the width: layout caches them, and asks again only
/// after the leaf's content was replaced ([`crate::Tree::set_content`]).
pub trait Content: fmt::Debug {
    /// The least width the content can be shown at -- a paragraph's
    /// longest word -- and the width it likes -- the paragraph on one line.
    fn width(&self) -> Extent;

    /// The heights at `width`, which may be below the minimum width where
    /// a parent has less room than its children need.
    fn height(&self, width: i32) -> Height;
}

/// Content of a fixed size: an icon, a picture shown at its size, a
/// spacer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Fixed {
    /// Its width and its height, each both the least and the preferred.
    pub size: crate::Size,
}

impl Content for Fixed {
    fn width(&self) -> Extent {
        Extent::exactly(self.size.width)
    }

    fn height(&self, _width: i32) -> Height {
        Height::new(Extent::exactly(self.size.height))
    }
}

#[cfg(test)]
mod tests {
    use super::{Baseline, Content, Extent, Fixed, Height};
    use crate::Size;

    #[test]
    fn an_extent_never_has_a_natural_length_below_its_minimum() {
        assert_eq!(
            Extent::new(30, 10),
            Extent {
                minimum: 30,
                natural: 30
            }
        );
        assert_eq!(
            Extent::new(-4, -2),
            Extent {
                minimum: 0,
                natural: 0
            }
        );
        assert_eq!(
            Extent::exactly(12),
            Extent {
                minimum: 12,
                natural: 12
            }
        );
    }

    #[test]
    fn fixed_content_is_its_size_at_every_width() {
        let fixed = Fixed {
            size: Size::new(16, 24),
        };
        assert_eq!(fixed.width(), Extent::exactly(16));
        assert_eq!(fixed.height(0), Height::new(Extent::exactly(24)));
        assert_eq!(fixed.height(1_000), Height::new(Extent::exactly(24)));
    }

    #[test]
    fn a_height_carries_the_baseline_it_is_given() {
        let baseline = Baseline {
            minimum: 9,
            natural: 11,
        };
        let height = Height::new(Extent::new(10, 14)).with_baseline(baseline);
        assert_eq!(height.baseline, Some(baseline));
        assert_eq!(height.extent, Extent::new(10, 14));
    }
}
