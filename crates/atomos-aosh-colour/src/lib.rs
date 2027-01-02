// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/color/src/lib.rs`; its names by atomos's
//! rules, in British spelling, a colour's palette indexes and its 24 bits
//! answered for the colours that have them rather than asserted, and the
//! nearest palette entry found without a panic.
//!
//! The colours a person names to `set_color` and the colour variables
//! (`fish_color_*`): the special `normal`, the sixteen named colours with
//! their aliases, and an RGB colour written in hexadecimal, `#RGB` or
//! `#RRGGBB` with its `#` optional (`doc_src/cmds/set_color.rst`); and the
//! nearest entry of the terminal's 16- or 256-colour palette for an RGB
//! colour, for a terminal that shows no 24-bit colour.
//!
//! ```
//! use atomos_aosh_colour::Colour;
//! use atomos_aosh_widestring::L;
//!
//! let orange = Colour::from_wstr(L!("#F3A035"));
//! assert_eq!(orange, Some(Colour::from_rgb(0xF3, 0xA0, 0x35)));
//! assert_eq!(Colour::from_wstr(L!("MaGeNTa")), Some(Colour::Named { index: 5 }));
//!
//! // Where only the sixteen are shown, an RGB colour is drawn as the
//! // nearest of them: this orange as bright yellow, the palette's 11.
//! assert_eq!(orange.and_then(Colour::name_index), Some(11));
//! ```

#![forbid(unsafe_code)]

use std::cmp::Ordering;

use atomos_aosh_common::assert_sorted_by_name;
use atomos_aosh_widestring::{L, wstr};

/// A colour of 24 bits, a byte each for its red, green and blue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Colour24 {
    /// The red part.
    pub r: u8,
    /// The green part.
    pub g: u8,
    /// The blue part.
    pub b: u8,
}

impl Colour24 {
    /// The colour `bits` holds as `0xRRGGBB`, the palettes' form; a byte
    /// above the 24 bits is no part of it (every palette entry is checked
    /// to have none, below).
    const fn from_bits(bits: u32) -> Self {
        let [_, r, g, b] = bits.to_be_bytes();
        Self { r, g, b }
    }
}

/// A colour a face names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Colour {
    /// No colour: the face leaves the colour as the terminal has it.
    None,
    /// One of the sixteen named colours, by its palette index (0 to 15),
    /// or an entry of the 256-colour palette.
    Named {
        /// The entry's index in the terminal's palette.
        index: u8,
    },
    /// A colour of 24 bits.
    Rgb(Colour24),
    /// The special colour `normal`: the terminal's default.
    Normal,
}

impl Colour {
    /// The named colour white.
    pub const WHITE: Self = Self::Named { index: 7 };

    /// The named colour black.
    pub const BLACK: Self = Self::Named { index: 0 };

    /// The colour `name` names: `normal`, a named colour or an alias of one
    /// in any case, or an RGB colour in hexadecimal; `None` for any other
    /// word.
    #[must_use]
    pub fn from_wstr(name: &wstr) -> Option<Self> {
        Self::try_parse_special(name)
            .or_else(|| Self::try_parse_named(name))
            .or_else(|| Self::try_parse_rgb(name))
    }

    /// The RGB colour of these parts.
    #[must_use]
    pub const fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        Self::Rgb(Colour24 { r, g, b })
    }

    /// Whether this is the special colour `normal`.
    #[must_use]
    pub const fn is_normal(self) -> bool {
        matches!(self, Self::Normal)
    }

    /// Whether this is no colour at all.
    #[must_use]
    pub const fn is_none(self) -> bool {
        matches!(self, Self::None)
    }

    /// Whether this is a named colour (such as `magenta`) or an entry of
    /// the palette.
    #[must_use]
    pub const fn is_named(self) -> bool {
        matches!(self, Self::Named { .. })
    }

    /// Whether this is a colour of 24 bits.
    #[must_use]
    pub const fn is_rgb(self) -> bool {
        matches!(self, Self::Rgb(_))
    }

    /// Whether this is special: neither named nor of 24 bits.
    #[must_use]
    pub const fn is_special(self) -> bool {
        !self.is_named() && !self.is_rgb()
    }

    /// Whether a terminal that shows only greys may draw this colour: the
    /// special colours, black, the two greys and white of the sixteen, the
    /// 256-colour palette's black (16) and its 24 greys (232 to 255), and
    /// an RGB colour whose three parts are equal.
    #[must_use]
    pub fn is_greyscale(self) -> bool {
        match self {
            Self::None | Self::Normal => true,
            Self::Named { index } => [0, 7, 8, 15, 16].contains(&index) || index >= 232,
            Self::Rgb(rgb) => rgb.r == rgb.g && rgb.r == rgb.b,
        }
    }

    /// The index of the sixteen named colours this colour is drawn as: its
    /// own for a named colour, the nearest for an RGB colour, and none for a
    /// special colour, which is drawn by no index.
    #[must_use]
    pub fn name_index(self) -> Option<u8> {
        match self {
            Self::Named { index } => Some(index),
            Self::Rgb(rgb) => Some(nearest_entry(rgb, &TERM16_COLOURS, 0)),
            Self::None | Self::Normal => None,
        }
    }

    /// The index of the 256-colour palette's entry nearest to an RGB
    /// colour, from its 6x6x6 cube and its greys (16 to 255); none for any
    /// other colour.
    #[must_use]
    pub fn palette256_index(self) -> Option<u8> {
        match self {
            Self::Rgb(rgb) => Some(nearest_entry(rgb, &TERM256_COLOURS, 16)),
            Self::None | Self::Named { .. } | Self::Normal => None,
        }
    }

    /// The 24 bits of an RGB colour; none for any other colour.
    #[must_use]
    pub const fn rgb(self) -> Option<Colour24> {
        match self {
            Self::Rgb(rgb) => Some(rgb),
            Self::None | Self::Named { .. } | Self::Normal => None,
        }
    }

    /// The special colour `special` names, in any case: `normal` alone.
    fn try_parse_special(special: &wstr) -> Option<Self> {
        (simple_icase_compare(special, L!("normal")) == Ordering::Equal).then_some(Self::Normal)
    }

    /// The RGB colour of a hexadecimal word, in any case, with one leading
    /// `#` or none: `#FA3`, `#F3A035`, `FA3` or `F3A035`. None for a word of
    /// another length or with a character that is no hexadecimal digit.
    fn try_parse_rgb(mut word: &wstr) -> Option<Self> {
        if word.chars().next()? == '#' {
            word = &word[1..];
        }

        let mut digits = word
            .chars()
            .map_while(|c| c.to_digit(16).and_then(|digit| u8::try_from(digit).ok()));

        let (r, g, b) = match word.len() {
            3 => (
                digits.next().map(|digit| digit * 16 + digit)?,
                digits.next().map(|digit| digit * 16 + digit)?,
                digits.next().map(|digit| digit * 16 + digit)?,
            ),
            6 => (
                digits.next()? * 16 + digits.next()?,
                digits.next()? * 16 + digits.next()?,
                digits.next()? * 16 + digits.next()?,
            ),
            _ => return None,
        };
        Some(Self::from_rgb(r, g, b))
    }

    /// The named colour `name` names, in any case, an alias too.
    fn try_parse_named(name: &wstr) -> Option<Self> {
        let at = NAMED_COLOURS
            .binary_search_by(|colour| simple_icase_compare(colour.name, name))
            .ok()?;
        Some(Self::Named {
            index: NAMED_COLOURS[at].index,
        })
    }
}

/// How two words compare where their ASCII letters' case is ignored.
fn simple_icase_compare(left: &wstr, right: &wstr) -> Ordering {
    let left = left.chars().map(|c| c.to_ascii_lowercase());
    let right = right.chars().map(|c| c.to_ascii_lowercase());
    left.cmp(right)
}

/// A named colour: its name, its palette index, and whether the name is an
/// alias of another name of the same index.
#[derive(Debug)]
pub struct NamedColour {
    /// The name a person writes.
    pub name: &'static wstr,
    /// The palette index it is drawn as.
    pub index: u8,
    /// Whether the name is an alias, not listed as a colour of its own.
    pub alias: bool,
}

/// The named colours, sorted by name for the search; which index each
/// stands for is `set_color`'s documentation's (`doc_src/cmds/set_color.rst`).
#[rustfmt::skip]
pub const NAMED_COLOURS: &[NamedColour] = &[
    // Keep this sorted alphabetically
    NamedColour {name: L!("black"), index: 0, alias: false},
    NamedColour {name: L!("blue"), index: 4, alias: false},
    NamedColour {name: L!("brblack"), index: 8, alias: false},
    NamedColour {name: L!("brblue"), index: 12, alias: false},
    NamedColour {name: L!("brbrown"), index: 11, alias: true},
    NamedColour {name: L!("brcyan"), index: 14, alias: false},
    NamedColour {name: L!("brgreen"), index: 10, alias: false},
    NamedColour {name: L!("brgrey"), index: 8, alias: true},
    NamedColour {name: L!("brmagenta"), index: 13, alias: false},
    NamedColour {name: L!("brown"), index: 3, alias: true},
    NamedColour {name: L!("brpurple"), index: 13, alias: true},
    NamedColour {name: L!("brred"), index: 9, alias: false},
    NamedColour {name: L!("brwhite"), index: 15, alias: false},
    NamedColour {name: L!("bryellow"), index: 11, alias: false},
    NamedColour {name: L!("cyan"), index: 6, alias: false},
    NamedColour {name: L!("green"), index: 2, alias: false},
    NamedColour {name: L!("grey"), index: 7, alias: true},
    NamedColour {name: L!("magenta"), index: 5, alias: false},
    NamedColour {name: L!("purple"), index: 5, alias: true},
    NamedColour {name: L!("red"), index: 1, alias: false},
    NamedColour {name: L!("white"), index: 7, alias: false},
    NamedColour {name: L!("yellow"), index: 3, alias: false},
];

assert_sorted_by_name!(NAMED_COLOURS);

// Each of the sixteen palette entries has exactly one name that is no alias.
const _: () = {
    let mut colour_count = [0; 16];
    let mut at = 0;
    while at < NAMED_COLOURS.len() {
        if !NAMED_COLOURS[at].alias {
            colour_count[NAMED_COLOURS[at].index as usize] += 1;
        }
        at += 1;
    }
    at = 0;
    while at < colour_count.len() {
        assert!(
            colour_count[at] != 0,
            "missing main colour in NAMED_COLOURS"
        );
        assert!(
            colour_count[at] <= 1,
            "duplicated main colour in NAMED_COLOURS"
        );
        at += 1;
    }
};

/// The entry of `palette` nearest to `colour` by the squared distance of
/// their parts, the first of equals, as its index counted from `first`.
/// A palette has at most `256 - first` entries (checked below), so every
/// index fits.
fn nearest_entry(colour: Colour24, palette: &[u32], first: u8) -> u8 {
    fn squared_difference(a: u8, b: u8) -> u32 {
        u32::from(a.abs_diff(b)).pow(2)
    }

    let mut nearest = (first, u32::MAX);
    for (index, &bits) in (first..=u8::MAX).zip(palette) {
        let Colour24 { r, g, b } = Colour24::from_bits(bits);
        let distance = squared_difference(r, colour.r)
            + squared_difference(g, colour.g)
            + squared_difference(b, colour.b);
        if distance < nearest.1 {
            nearest = (index, distance);
        }
    }
    nearest.0
}

/// The sixteen named colours as xterm draws them, by palette index.
const TERM16_COLOURS: [u32; 16] = [
    0x00_0000, // Black
    0x80_0000, // Red
    0x00_8000, // Green
    0x80_8000, // Yellow
    0x00_0080, // Blue
    0x80_0080, // Magenta
    0x00_8080, // Cyan
    0xc0_c0c0, // White
    0x80_8080, // Bright Black
    0xFF_0000, // Bright Red
    0x00_FF00, // Bright Green
    0xFF_FF00, // Bright Yellow
    0x00_00FF, // Bright Blue
    0xFF_00FF, // Bright Magenta
    0x00_FFFF, // Bright Cyan
    0xFF_FFFF, // Bright White
];

/// The 256-colour palette's entries from 16 on, as xterm draws them: its
/// 6x6x6 colour cube, then its 24 greys.
#[rustfmt::skip]
const TERM256_COLOURS: [u32; 240] = [
    0x00_0000, 0x00_005f, 0x00_0087, 0x00_00af, 0x00_00d7, 0x00_00ff, 0x00_5f00, 0x00_5f5f, 0x00_5f87,
    0x00_5faf, 0x00_5fd7, 0x00_5fff, 0x00_8700, 0x00_875f, 0x00_8787, 0x00_87af, 0x00_87d7, 0x00_87ff,
    0x00_af00, 0x00_af5f, 0x00_af87, 0x00_afaf, 0x00_afd7, 0x00_afff, 0x00_d700, 0x00_d75f, 0x00_d787,
    0x00_d7af, 0x00_d7d7, 0x00_d7ff, 0x00_ff00, 0x00_ff5f, 0x00_ff87, 0x00_ffaf, 0x00_ffd7, 0x00_ffff,
    0x5f_0000, 0x5f_005f, 0x5f_0087, 0x5f_00af, 0x5f_00d7, 0x5f_00ff, 0x5f_5f00, 0x5f_5f5f, 0x5f_5f87,
    0x5f_5faf, 0x5f_5fd7, 0x5f_5fff, 0x5f_8700, 0x5f_875f, 0x5f_8787, 0x5f_87af, 0x5f_87d7, 0x5f_87ff,
    0x5f_af00, 0x5f_af5f, 0x5f_af87, 0x5f_afaf, 0x5f_afd7, 0x5f_afff, 0x5f_d700, 0x5f_d75f, 0x5f_d787,
    0x5f_d7af, 0x5f_d7d7, 0x5f_d7ff, 0x5f_ff00, 0x5f_ff5f, 0x5f_ff87, 0x5f_ffaf, 0x5f_ffd7, 0x5f_ffff,
    0x87_0000, 0x87_005f, 0x87_0087, 0x87_00af, 0x87_00d7, 0x87_00ff, 0x87_5f00, 0x87_5f5f, 0x87_5f87,
    0x87_5faf, 0x87_5fd7, 0x87_5fff, 0x87_8700, 0x87_875f, 0x87_8787, 0x87_87af, 0x87_87d7, 0x87_87ff,
    0x87_af00, 0x87_af5f, 0x87_af87, 0x87_afaf, 0x87_afd7, 0x87_afff, 0x87_d700, 0x87_d75f, 0x87_d787,
    0x87_d7af, 0x87_d7d7, 0x87_d7ff, 0x87_ff00, 0x87_ff5f, 0x87_ff87, 0x87_ffaf, 0x87_ffd7, 0x87_ffff,
    0xaf_0000, 0xaf_005f, 0xaf_0087, 0xaf_00af, 0xaf_00d7, 0xaf_00ff, 0xaf_5f00, 0xaf_5f5f, 0xaf_5f87,
    0xaf_5faf, 0xaf_5fd7, 0xaf_5fff, 0xaf_8700, 0xaf_875f, 0xaf_8787, 0xaf_87af, 0xaf_87d7, 0xaf_87ff,
    0xaf_af00, 0xaf_af5f, 0xaf_af87, 0xaf_afaf, 0xaf_afd7, 0xaf_afff, 0xaf_d700, 0xaf_d75f, 0xaf_d787,
    0xaf_d7af, 0xaf_d7d7, 0xaf_d7ff, 0xaf_ff00, 0xaf_ff5f, 0xaf_ff87, 0xaf_ffaf, 0xaf_ffd7, 0xaf_ffff,
    0xd7_0000, 0xd7_005f, 0xd7_0087, 0xd7_00af, 0xd7_00d7, 0xd7_00ff, 0xd7_5f00, 0xd7_5f5f, 0xd7_5f87,
    0xd7_5faf, 0xd7_5fd7, 0xd7_5fff, 0xd7_8700, 0xd7_875f, 0xd7_8787, 0xd7_87af, 0xd7_87d7, 0xd7_87ff,
    0xd7_af00, 0xd7_af5f, 0xd7_af87, 0xd7_afaf, 0xd7_afd7, 0xd7_afff, 0xd7_d700, 0xd7_d75f, 0xd7_d787,
    0xd7_d7af, 0xd7_d7d7, 0xd7_d7ff, 0xd7_ff00, 0xd7_ff5f, 0xd7_ff87, 0xd7_ffaf, 0xd7_ffd7, 0xd7_ffff,
    0xff_0000, 0xff_005f, 0xff_0087, 0xff_00af, 0xff_00d7, 0xff_00ff, 0xff_5f00, 0xff_5f5f, 0xff_5f87,
    0xff_5faf, 0xff_5fd7, 0xff_5fff, 0xff_8700, 0xff_875f, 0xff_8787, 0xff_87af, 0xff_87d7, 0xff_87ff,
    0xff_af00, 0xff_af5f, 0xff_af87, 0xff_afaf, 0xff_afd7, 0xff_afff, 0xff_d700, 0xff_d75f, 0xff_d787,
    0xff_d7af, 0xff_d7d7, 0xff_d7ff, 0xff_ff00, 0xff_ff5f, 0xff_ff87, 0xff_ffaf, 0xff_ffd7, 0xff_ffff,
    0x08_0808, 0x12_1212, 0x1c_1c1c, 0x26_2626, 0x30_3030, 0x3a_3a3a, 0x44_4444, 0x4e_4e4e, 0x58_5858,
    0x62_6262, 0x6c_6c6c, 0x76_7676, 0x80_8080, 0x8a_8a8a, 0x94_9494, 0x9e_9e9e, 0xa8_a8a8, 0xb2_b2b2,
    0xbc_bcbc, 0xc6_c6c6, 0xd0_d0d0, 0xda_dada, 0xe4_e4e4, 0xee_eeee,
];

// Every palette entry is 24 bits, and each palette fits the indexes it is
// counted from: the sixteen from 0, the 256-colour palette's from 16.
const _: () = {
    let mut at = 0;
    while at < TERM16_COLOURS.len() {
        assert!(
            TERM16_COLOURS[at] >> 24 == 0,
            "a palette entry above 24 bits"
        );
        at += 1;
    }
    at = 0;
    while at < TERM256_COLOURS.len() {
        assert!(
            TERM256_COLOURS[at] >> 24 == 0,
            "a palette entry above 24 bits"
        );
        at += 1;
    }
    assert!(
        16 + TERM256_COLOURS.len() == 256,
        "the palette's 256 entries"
    );
};

#[cfg(test)]
mod tests {
    use atomos_aosh_widestring::{L, WString, wstr};

    use super::{Colour, Colour24, NAMED_COLOURS, TERM16_COLOURS, TERM256_COLOURS};

    /// The colour `word` names, read as `set_color` reads it.
    fn read(word: &str) -> Option<Colour> {
        Colour::from_wstr(&WString::from_str(word))
    }

    /// Verifies: REQ-SHELL-101. Technique: partition. Oracle: specification
    /// (`doc_src/cmds/set_color.rst`: RGB colours in hexadecimal, with or
    /// without `#`, and the named colours in any case).
    #[test]
    fn rgb_words_and_named_colours_are_read_in_any_case() {
        for word in ["#FF00A0", "FF00A0", "#F30", "F30", "f30", "#FF30a5"] {
            assert!(read(word).is_some_and(Colour::is_rgb), "{word}");
        }
        for word in ["magenta", "MaGeNTa", "brgrey", "BRPURPLE"] {
            assert!(read(word).is_some_and(Colour::is_named), "{word}");
        }
        assert_eq!(read("Normal"), Some(Colour::Normal));
        for word in ["3f30", "##f30", "mooganta", "", "#"] {
            assert_eq!(read(word), None, "{word}");
        }
    }

    /// Verifies: REQ-SHELL-101. Technique: equivalence partition and
    /// boundary values (three and six digits, a `#` or none). Oracle:
    /// specification (`set_color.rst`: `#RGB` and `#RRGGBB`, a digit of
    /// the short form doubled).
    #[test]
    fn a_hexadecimal_word_of_three_or_six_digits_is_an_rgb_colour() {
        assert_eq!(
            Colour::try_parse_rgb(L!("#F3A")),
            Some(Colour::from_rgb(0xFF, 0x33, 0xAA))
        );
        assert_eq!(
            Colour::try_parse_rgb(L!("F3A")),
            Some(Colour::from_rgb(0xFF, 0x33, 0xAA))
        );
        assert_eq!(
            Colour::try_parse_rgb(L!("#F3A035")),
            Some(Colour::from_rgb(0xF3, 0xA0, 0x35))
        );
        assert_eq!(
            Colour::try_parse_rgb(L!("F3A035")),
            Some(Colour::from_rgb(0xF3, 0xA0, 0x35))
        );
        assert_eq!(read("FAF"), Some(Colour::from_rgb(0xff, 0xaa, 0xff)));
    }

    /// Verifies: REQ-SHELL-101. Technique: boundary values and error
    /// guessing (a length of four and five, a digit out of range, a second
    /// or a misplaced `#`). Oracle: specification (`set_color.rst`).
    #[test]
    fn a_word_of_another_length_or_with_no_hexadecimal_digit_is_no_rgb_colour() {
        for word in [
            "#F3A03",
            "F3A0",
            "#GFA",
            "F3G035",
            "##F3A",
            "###F3A035",
            "F3A#",
            "#F#3A",
            "##FF00A0",
        ] {
            assert_eq!(
                Colour::try_parse_rgb(&WString::from_str(word)),
                None,
                "{word}"
            );
        }
    }

    /// Verifies: REQ-SHELL-106. Technique: exhaustive over the greys of 8
    /// bits (fish's regression test of an overflow of the distance's
    /// product). Oracle: invariant (an RGB colour always has a nearest
    /// palette entry of the sixteen and of the 256).
    #[test]
    fn every_grey_has_a_nearest_entry_of_either_palette() {
        for level in 0..=u8::MAX {
            let grey = Colour::Rgb(Colour24 {
                r: level,
                g: level,
                b: level,
            });
            assert!(grey.name_index().is_some_and(|index| index < 16));
            assert!(grey.palette256_index().is_some_and(|index| index >= 16));
        }
    }

    /// Verifies: REQ-SHELL-106. Technique: decision table (each palette's
    /// own entries, and colours between them). Oracle: specification (an
    /// entry of a palette is its own nearest; xterm's palette as fish
    /// lists it).
    #[test]
    fn a_palette_entry_is_its_own_nearest_and_others_go_to_the_closest() {
        for (index, &bits) in (0..).zip(&TERM16_COLOURS) {
            let [_, r, g, b] = bits.to_be_bytes();
            assert_eq!(Colour::from_rgb(r, g, b).name_index(), Some(index));
        }
        for (index, &bits) in (16..=u8::MAX).zip(&TERM256_COLOURS) {
            let [_, r, g, b] = bits.to_be_bytes();
            assert_eq!(Colour::from_rgb(r, g, b).palette256_index(), Some(index));
        }
        // An orange nearer to the sixteen's bright yellow (0xFFFF00, a
        // squared distance of 11978) than to their yellow (17058).
        assert_eq!(Colour::from_rgb(0xF3, 0xA0, 0x35).name_index(), Some(11));
        // A blue between the cube's levels 0x5f and 0x87, nearer the latter.
        assert_eq!(Colour::from_rgb(0, 0, 0x80).palette256_index(), Some(18));
    }

    /// Verifies: REQ-SHELL-106. Technique: partition (a colour of each
    /// kind). Oracle: specification (a named colour is drawn by its own
    /// index, an RGB colour by a palette's or its 24 bits, a special
    /// colour by none of them).
    #[test]
    fn each_kind_of_colour_answers_the_indexes_and_bits_it_has() {
        let named = Colour::Named { index: 9 };
        let rgb = Colour::from_rgb(1, 2, 3);
        assert_eq!(named.name_index(), Some(9));
        assert_eq!(named.palette256_index(), None);
        assert_eq!(named.rgb(), None);
        assert_eq!(rgb.rgb(), Some(Colour24 { r: 1, g: 2, b: 3 }));
        for special in [Colour::None, Colour::Normal] {
            assert!(special.is_special());
            assert_eq!(special.name_index(), None);
            assert_eq!(special.palette256_index(), None);
            assert_eq!(special.rgb(), None);
        }
        assert!(Colour::None.is_none() && !Colour::Normal.is_none());
        assert!(Colour::Normal.is_normal() && !Colour::None.is_normal());
        assert!(!named.is_special() && !rgb.is_special());
    }

    /// Verifies: REQ-SHELL-106. Technique: partition (each kind, a grey
    /// and a colour of each). Oracle: specification (the greys of xterm's
    /// sixteen and of its 256-colour palette, 232 to 255; an RGB grey has
    /// three equal parts).
    #[test]
    fn only_the_special_colours_and_the_greys_are_greyscale() {
        for grey in [0, 7, 8, 15, 16, 232, 255] {
            assert!(Colour::Named { index: grey }.is_greyscale(), "{grey}");
        }
        for colour in [1, 9, 17, 231] {
            assert!(!Colour::Named { index: colour }.is_greyscale(), "{colour}");
        }
        assert!(Colour::None.is_greyscale() && Colour::Normal.is_greyscale());
        assert!(Colour::from_rgb(9, 9, 9).is_greyscale());
        assert!(!Colour::from_rgb(9, 9, 8).is_greyscale());
        assert!(!Colour::from_rgb(8, 9, 9).is_greyscale());
        assert_eq!(Colour::WHITE, Colour::Named { index: 7 });
        assert_eq!(Colour::BLACK, Colour::Named { index: 0 });
    }

    /// Verifies: REQ-SHELL-101. Technique: invariant over the whole table.
    /// Oracle: specification (`set_color --print-colors` lists each named
    /// colour; every name and alias reads back as its own index).
    #[test]
    fn every_named_colour_and_alias_reads_back_as_its_index() {
        for colour in NAMED_COLOURS {
            let name: &wstr = colour.name;
            assert_eq!(
                Colour::from_wstr(name),
                Some(Colour::Named {
                    index: colour.index
                })
            );
        }
    }
}
