// SPDX-License-Identifier: GPL-3.0-or-later

//! The colour a person may give the name of an alarm, a timer or a
//! stopwatch, new in the port (the owner, 2026-12-22): one of a small
//! palette, or none.
//!
//! The palette is libadwaita's nine accent colours (`AdwAccentColor`, 1.6),
//! in libadwaita's order and by libadwaita's names, so that the Clocks
//! invent no colour of their own: the program maps a [`Colour`] to
//! libadwaita's, and the desktop kit draws it as libadwaita's standalone
//! colour of the light or the dark style, whose contrast against the
//! backgrounds the kit's tests hold. A record keeps a colour by its word
//! ([`Colour::word`]), as it keeps a sound.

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

    /// The colour's word: libadwaita's name of it, which a record keeps.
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
    use super::Colour;

    #[test]
    fn every_colour_is_found_by_its_word_and_no_other_word_is_a_colour() {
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
        assert_eq!(Colour::of_word("Blue"), None);
        assert_eq!(Colour::of_word(""), None);
        assert_eq!(Colour::of_word("accent"), None);
    }
}
