// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The type scale: libadwaita's text styles ([`TypeStyle`]) and the font
//! each asks of the person's interface or monospace font ([`Font`]). The
//! family and the base size are the person's font settings; a style
//! changes only the weight, the size relative to that base, and the
//! figures.

use crate::look;

/// A text style, as libadwaita's style classes name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeStyle {
    /// The largest title (`.title-1`).
    Title1,
    /// `.title-2`.
    Title2,
    /// `.title-3`.
    Title3,
    /// The smallest title (`.title-4`).
    Title4,
    /// A heading: a group's or a dialog's (`.heading`).
    Heading,
    /// A heading in caption size (`.caption-heading`).
    CaptionHeading,
    /// A caption (`.caption`).
    Caption,
    /// Running text (`.body`).
    Body,
    /// Text in the monospace font (`.monospace`).
    Monospace,
    /// Figures of one width, so that numbers that change keep their place
    /// (`.numeric`, OpenType's `tnum`).
    Numeric,
}

/// Which of the person's fonts a text is set in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// The interface font.
    Interface,
    /// The monospace font, at its own size.
    Monospace,
}

/// What a text style asks of its font.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Font {
    weight: Option<u16>,
    size: Option<u16>,
    family: Family,
    tabular: bool,
}

impl Font {
    /// The font as the look states it for a style.
    pub(crate) const fn new(
        weight: Option<u16>,
        size: Option<u16>,
        family: Family,
        tabular: bool,
    ) -> Self {
        Self {
            weight,
            size,
            family,
            tabular,
        }
    }

    /// Its weight, OpenType's from 100 to 900; none where the style keeps
    /// the weight of the text around it.
    #[must_use]
    pub const fn weight(self) -> Option<u16> {
        self.weight
    }

    /// Its size in percent of its family's base size; none where the
    /// style keeps the size of the text around it.
    #[must_use]
    pub const fn size(self) -> Option<u16> {
        self.size
    }

    /// The font family it is set in.
    #[must_use]
    pub const fn family(self) -> Family {
        self.family
    }

    /// Whether its figures are all of one width.
    #[must_use]
    pub const fn tabular(self) -> bool {
        self.tabular
    }
}

impl TypeStyle {
    /// The font it asks.
    #[must_use]
    pub const fn font(self) -> Font {
        look::font(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{Family, TypeStyle};

    /// Verifies: M22.505. Technique: exhaustive. Oracle: invariant (each
    /// title is at least as large as the next and bolder or alike).
    #[test]
    fn each_title_is_at_least_as_large_and_as_bold_as_the_next() {
        let titles = [
            TypeStyle::Title1,
            TypeStyle::Title2,
            TypeStyle::Title3,
            TypeStyle::Title4,
            TypeStyle::Heading,
        ];
        for pair in titles.windows(2) {
            let (larger, smaller) = (pair[0].font(), pair[1].font());
            assert!(larger.size().unwrap_or(100) >= smaller.size().unwrap_or(100));
            assert!(larger.weight() >= smaller.weight(), "{pair:?}");
        }
    }

    /// Verifies: M22.505. Technique: partition. Oracle: specification (the
    /// two styles that change no weight or size).
    #[test]
    fn monospace_changes_the_family_and_numeric_the_figures_alone() {
        let monospace = TypeStyle::Monospace.font();
        assert_eq!(monospace.family(), Family::Monospace);
        assert_eq!((monospace.weight(), monospace.size()), (None, None));
        let numeric = TypeStyle::Numeric.font();
        assert!(numeric.tabular());
        assert_eq!(numeric.family(), Family::Interface);
        assert_eq!((numeric.weight(), numeric.size()), (None, None));
        assert!(!TypeStyle::Body.font().tabular());
    }
}
