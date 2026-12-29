// SPDX-License-Identifier: Apache-2.0

//! The desktop's one set of widths (the desktop's rulebook, R23.7): every
//! window works down to the HIG's phone size, [`MINIMUM_SIZE`], and
//! rearranges only at the three widths of [`Breakpoint`]. It is the one
//! table: the apps' breakpoints, the kit's templates' conditions and the
//! rulebook's check are read from it, and no width of an app's own can be
//! written, since a breakpoint is one of the three or nothing.
//!
//! A breakpoint is chosen within the layout pass, from the width available
//! to the node that evaluates it ([`Container::Breakpoints`], a window's
//! content), which takes all of it: never from a window's size before it was laid
//! out, so that at width 0 the narrowest applies as at any other width,
//! and the same width always chooses the same breakpoint, whatever the
//! width was before (no hysteresis). Below it, an [`Adaptive`] value --
//! a box's axis, a stack's page, whether an item is shown -- takes the
//! variant of the breakpoint that applies, or its own value where that
//! breakpoint names none: libadwaita's breakpoints, the last that matches
//! applied alone.
//!
//! The widths are in `sp`, libadwaita's unit that moves with the text's
//! scale. The desktop has no setting of the text's size (decision 0393,
//! D-20261226-1638), so an `sp` is one logical pixel; the unit stays in
//! the condition's written form, which libadwaita's templates read until
//! the last app is ported.
//!
//! [`Container::Breakpoints`]: crate::Container::Breakpoints

use std::fmt;

use crate::Size;

/// The smallest size every window works at (the HIG, "Adaptive Design";
/// R23.7): 360 by 294.
pub const MINIMUM_SIZE: Size = Size {
    width: 360,
    height: 294,
};

/// One of the desktop's three widths, each the greatest width at which it
/// applies (R23.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Breakpoint {
    /// Phone width, up to 400: button labels become icons, a row's
    /// secondary actions fold into a menu, the header keeps its start
    /// action, title and menu.
    Compact,
    /// Up to 600, one pane: sidebars collapse, utility panes become bottom
    /// sheets, the view switcher moves to the bottom bar, the tab bar
    /// gives way to the tab button.
    Narrow,
    /// Up to 720: content set in two columns side by side reflows into
    /// one.
    TwoColumn,
}

impl Breakpoint {
    /// Every breakpoint, the narrowest first.
    pub const ALL: [Self; 3] = [Self::Compact, Self::Narrow, Self::TwoColumn];

    /// The greatest width, in `sp`, at which the breakpoint applies.
    #[must_use]
    pub fn maximum_width(self) -> i32 {
        match self {
            Self::Compact => 400,
            Self::Narrow => 600,
            Self::TwoColumn => 720,
        }
    }

    /// The breakpoint a node `width` wide is in: the narrowest that
    /// applies, or none above the widest.
    #[must_use]
    pub fn at(width: i32) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|breakpoint| width <= breakpoint.maximum_width())
    }

    /// The breakpoint's place in [`Self::ALL`], the one order every table
    /// kept by breakpoint follows.
    pub(crate) fn index(self) -> usize {
        match self {
            Self::Compact => 0,
            Self::Narrow => 1,
            Self::TwoColumn => 2,
        }
    }
}

/// The condition as libadwaita's templates write it, `max-width: 400sp`.
impl fmt::Display for Breakpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "max-width: {}sp", self.maximum_width())
    }
}

/// A value that changes at the breakpoints: its own value, and the
/// variants of the breakpoints it names. Where a breakpoint applies that
/// it names, its variant holds; where none applies, or one it does not
/// name, its own value does -- as libadwaita applies the setters of the
/// last breakpoint that matches alone, every other property back at its
/// value outside the breakpoints. A value meant at every width up to a
/// breakpoint is named at each narrower one too, as the apps' templates
/// repeat their setters.
///
/// ```
/// use atomos_layout::{Adaptive, Axis, Breakpoint};
///
/// let axis = Adaptive::new(Axis::Horizontal).at(Breakpoint::Narrow, Axis::Vertical);
/// assert_eq!(*axis.resolve(None), Axis::Horizontal);
/// assert_eq!(*axis.resolve(Some(Breakpoint::TwoColumn)), Axis::Horizontal);
/// assert_eq!(*axis.resolve(Some(Breakpoint::Narrow)), Axis::Vertical);
/// assert_eq!(*axis.resolve(Some(Breakpoint::Compact)), Axis::Horizontal);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Adaptive<T> {
    wide: T,
    variants: [Option<T>; 3],
}

impl<T> Adaptive<T> {
    /// `wide` at every width.
    #[must_use]
    pub fn new(wide: T) -> Self {
        Self {
            wide,
            variants: [None, None, None],
        }
    }

    /// The same, with `value` where `breakpoint` applies.
    #[must_use]
    pub fn at(mut self, breakpoint: Breakpoint, value: T) -> Self {
        self.variants[breakpoint.index()] = Some(value);
        self
    }

    /// The value where `breakpoint` applies, or none does.
    #[must_use]
    pub fn resolve(&self, breakpoint: Option<Breakpoint>) -> &T {
        breakpoint
            .and_then(|breakpoint| self.variants[breakpoint.index()].as_ref())
            .unwrap_or(&self.wide)
    }
}

impl<T: Default> Default for Adaptive<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> From<T> for Adaptive<T> {
    fn from(wide: T) -> Self {
        Self::new(wide)
    }
}

#[cfg(test)]
mod tests {
    use super::{Adaptive, Breakpoint, MINIMUM_SIZE};

    #[test]
    fn the_table_is_the_rulebook_s_three_widths_and_its_smallest_size() {
        let written: Vec<String> = Breakpoint::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            written,
            ["max-width: 400sp", "max-width: 600sp", "max-width: 720sp"]
        );
        assert_eq!((MINIMUM_SIZE.width, MINIMUM_SIZE.height), (360, 294));
    }

    #[test]
    fn a_width_is_in_the_narrowest_breakpoint_that_applies_at_each_boundary() {
        let at = |width| Breakpoint::at(width);
        assert_eq!(at(0), Some(Breakpoint::Compact));
        assert_eq!(at(-1), Some(Breakpoint::Compact));
        assert_eq!(at(400), Some(Breakpoint::Compact));
        assert_eq!(at(401), Some(Breakpoint::Narrow));
        assert_eq!(at(600), Some(Breakpoint::Narrow));
        assert_eq!(at(601), Some(Breakpoint::TwoColumn));
        assert_eq!(at(720), Some(Breakpoint::TwoColumn));
        assert_eq!(at(721), None);
        assert_eq!(at(i32::MAX), None);
    }

    #[test]
    fn a_variant_holds_where_its_breakpoint_applies_and_the_value_elsewhere() {
        let value = Adaptive::new("wide")
            .at(Breakpoint::TwoColumn, "two")
            .at(Breakpoint::Compact, "compact");
        assert_eq!(*value.resolve(None), "wide");
        assert_eq!(*value.resolve(Some(Breakpoint::TwoColumn)), "two");
        // Narrow names no variant: the value outside the breakpoints, as
        // libadwaita restores what the last breakpoint set.
        assert_eq!(*value.resolve(Some(Breakpoint::Narrow)), "wide");
        assert_eq!(*value.resolve(Some(Breakpoint::Compact)), "compact");
        let constant: Adaptive<u8> = 7.into();
        assert_eq!(*constant.resolve(Some(Breakpoint::Compact)), 7);
        assert!(!*Adaptive::<bool>::default().resolve(None));
    }
}
