// SPDX-License-Identifier: Apache-2.0

//! The desktop's label colours
//! ([decision 0267](../../../docs/decisions/0267-one-overview-shape.md),
//! the desktop's rulebook R23.16): the colour a person may give an item
//! they name -- an alarm, a stopwatch, a timer -- one of a small palette,
//! or none.
//!
//! The palette is libadwaita's nine accent colours (`AdwAccentColor`, 1.6),
//! in libadwaita's order and by libadwaita's names, so that no program of
//! the desktop invents a colour of its own. A colour is kept and carried
//! by its word ([`Colour::word`]): an app's record keeps it so, and a
//! provider's live item says it so to the shell (decision 0262, its
//! `colour` key). The desktop kit (`atomos_desktop_kit::colour`) maps a
//! [`Colour`] to libadwaita's and draws it in libadwaita's standalone form
//! of the light or the dark style, whose contrast its tests hold.
//!
//! It depends on nothing, so that the kit, an app's model and the shell's
//! model -- none of which may depend on another -- share the one palette.
//! A colour is never the only carrier of a meaning (WCAG 2.2, 1.4.1): the
//! item it marks keeps its name.

#![forbid(unsafe_code)]

/// A colour of the palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Colour {
    /// `blue`.
    Blue,
    /// `teal`.
    Teal,
    /// `green`.
    Green,
    /// `yellow`.
    Yellow,
    /// `orange`.
    Orange,
    /// `red`.
    Red,
    /// `pink`.
    Pink,
    /// `purple`.
    Purple,
    /// `slate`.
    Slate,
}

impl Colour {
    /// Every colour, in libadwaita's order.
    pub const ALL: [Self; 9] = [
        Self::Blue,
        Self::Teal,
        Self::Green,
        Self::Yellow,
        Self::Orange,
        Self::Red,
        Self::Pink,
        Self::Purple,
        Self::Slate,
    ];

    /// The colour's word: libadwaita's name of it, as its CSS variable
    /// `--accent-<word>` has it, which a record keeps and a live item says.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Teal => "teal",
            Self::Green => "green",
            Self::Yellow => "yellow",
            Self::Orange => "orange",
            Self::Red => "red",
            Self::Pink => "pink",
            Self::Purple => "purple",
            Self::Slate => "slate",
        }
    }

    /// The colour of a word; none for a word no colour has.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|colour| colour.word() == word)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Colour;

    #[test]
    fn every_colour_is_found_by_its_word_in_libadwaita_s_order() {
        for colour in Colour::ALL {
            assert_eq!(Colour::of_word(colour.word()), Some(colour));
        }
        let words: Vec<&str> = Colour::ALL.into_iter().map(Colour::word).collect();
        assert_eq!(
            words,
            [
                "blue", "teal", "green", "yellow", "orange", "red", "pink", "purple", "slate"
            ]
        );
    }

    #[test]
    fn a_word_of_another_case_or_of_no_colour_is_none() {
        for word in ["Blue", "BLUE", " blue", "blue ", "", "accent", "grey"] {
            assert_eq!(Colour::of_word(word), None, "{word:?}");
        }
    }

    /// Any word: half of them a colour's, the rest any text.
    fn words() -> impl Strategy<Value = String> {
        prop_oneof![
            proptest::sample::select(Colour::ALL.map(Colour::word).to_vec())
                .prop_map(str::to_owned),
            "\\PC{0,12}",
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// A word is a colour's exactly where that colour's word is it.
        #[test]
        fn a_word_is_a_colour_s_exactly_where_it_is_that_colour_s_word(word in words()) {
            match Colour::of_word(&word) {
                Some(colour) => prop_assert_eq!(colour.word(), word.as_str()),
                None => prop_assert!(Colour::ALL.iter().all(|colour| colour.word() != word)),
            }
        }
    }
}
