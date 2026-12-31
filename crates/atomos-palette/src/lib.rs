// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's colours: libadwaita's nine accent colours, one
//! type, [`Accent`], by their words and their bytes, which the portal
//! tells apps; and what the compositor draws without GTK -- the background
//! where no window is, the overview's backdrop, and in the accent the
//! border of the workspace shown in its strip; and the GNOME palette's 45
//! named colours, [`Swatch`], which libadwaita draws its other colours
//! from and the look's crate, `atomos-style`, takes. Each colour's bytes
//! are its red, green and blue in sRGB, a byte each, as a screen's
//! picture holds it.
//!
//! One place for each colour. An [`Accent`] is the colour a person may
//! give an item they name -- an alarm, a stopwatch, a timer
//! ([decision 0267](../../../docs/decisions/0267-one-overview-shape.md),
//! the desktop's rulebook R23.16) -- kept and carried by its word
//! ([`Accent::word`]): an app's record keeps it so, a provider's live item
//! says it so to the shell (decision 0262, its `colour` key), and the
//! desktop kit (`atomos_desktop_kit::colour`) draws it by libadwaita's
//! `--accent-<word>`. It is also the accent the portal tells apps by the
//! person's setting, and the outline the compositor draws a highlighted
//! window in. A test that looks for a colour on the screen takes it from
//! here, never from a constant of its own.
//!
//! It depends on nothing, so that the compositor, a GPL crate, the Apache
//! crates that test it, the kit, an app's model and the shell's model --
//! none of which may depend on another -- all reach it without a program's
//! licence changing by it (CONTRIBUTING §11). A colour is never the only carrier of
//! a meaning (WCAG 2.2, 1.4.1): the item it marks keeps its name.

#![forbid(unsafe_code)]

/// One of libadwaita's accent colours (`AdwAccentColor`, libadwaita 1.6),
/// in libadwaita's order and by libadwaita's names, so that no program of
/// the desktop invents a colour of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Accent {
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

impl Accent {
    /// Every accent, in libadwaita's order.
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

    /// GNOME's default accent: what GSettings' `org.gnome.desktop.interface`
    /// `accent-color` says unless the person chose another. The compositor
    /// draws the border of the workspace shown in the overview's strip and
    /// the place a window dragged to an edge would take in it.
    pub const DEFAULT: Self = Self::Blue;

    /// The accent's word: libadwaita's name of it, as its CSS variable
    /// `--accent-<word>` and GSettings' `accent-color` have it, which a
    /// record keeps and a live item says.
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

    /// The accent of a word; none for a word no accent has.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|accent| accent.word() == word)
    }

    /// The accent as libadwaita draws it (`adw-accent-color.c`,
    /// `adw_accent_color_to_rgba`), in sRGB bytes: what the compositor
    /// draws and the portal tells apps. A label colour is drawn in its
    /// standalone form, which libadwaita derives from this one.
    #[must_use]
    pub const fn srgb(self) -> [u8; 3] {
        match self {
            Self::Blue => Swatch::Blue3.srgb(),
            Self::Teal => [0x21, 0x90, 0xa4],
            Self::Green => [0x3a, 0x94, 0x4a],
            Self::Yellow => [0xc8, 0x88, 0x00],
            Self::Orange => [0xed, 0x5b, 0x00],
            Self::Red => [0xe6, 0x2d, 0x42],
            Self::Pink => [0xd5, 0x61, 0x99],
            Self::Purple => Swatch::Purple3.srgb(),
            Self::Slate => [0x6f, 0x83, 0x96],
        }
    }
}

/// libadwaita's red accent, `#e62d42` ([`Accent::Red`]): the mark the
/// compositor shows on every output while a screen cast runs, as
/// gnome-shell's recording indicator is red.
pub const CASTING: [u8; 3] = Accent::Red.srgb();

/// The overview's own colour beneath its workspace, `#222226`:
/// gnome-shell's `$system_base_color`.
pub const BACKDROP: [u8; 3] = [0x22, 0x22, 0x26];

/// What shows where no window is, until the shell draws a background:
/// `#241f31`, the darkest colour of GNOME's default background, the
/// palette's [`Swatch::Dark4`].
pub const BACKGROUND: [u8; 3] = Swatch::Dark4.srgb();

/// One of the GNOME palette's 45 named colours, as libadwaita 1.7 names
/// them in its stylesheet's `:root` (`--blue-1` to `--dark-5`, and as
/// GTK's named colours `@blue_1` to `@dark_5`): nine hues, each in five
/// steps from the lightest to the darkest. libadwaita draws its success,
/// warning, error and destructive colours from them, and the look's
/// crate, `atomos-style`, takes them from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Swatch {
    /// `blue-1`, `#99c1f1`.
    Blue1,
    /// `blue-2`, `#62a0ea`.
    Blue2,
    /// `blue-3`, `#3584e4`: the blue accent's own.
    Blue3,
    /// `blue-4`, `#1c71d8`.
    Blue4,
    /// `blue-5`, `#1a5fb4`.
    Blue5,
    /// `green-1`, `#8ff0a4`.
    Green1,
    /// `green-2`, `#57e389`.
    Green2,
    /// `green-3`, `#33d17a`.
    Green3,
    /// `green-4`, `#2ec27e`: success in the light style.
    Green4,
    /// `green-5`, `#26a269`: success in the dark style.
    Green5,
    /// `yellow-1`, `#f9f06b`.
    Yellow1,
    /// `yellow-2`, `#f8e45c`.
    Yellow2,
    /// `yellow-3`, `#f6d32d`.
    Yellow3,
    /// `yellow-4`, `#f5c211`.
    Yellow4,
    /// `yellow-5`, `#e5a50a`: warning in the light style.
    Yellow5,
    /// `orange-1`, `#ffbe6f`.
    Orange1,
    /// `orange-2`, `#ffa348`.
    Orange2,
    /// `orange-3`, `#ff7800`.
    Orange3,
    /// `orange-4`, `#e66100`.
    Orange4,
    /// `orange-5`, `#c64600`.
    Orange5,
    /// `red-1`, `#f66151`.
    Red1,
    /// `red-2`, `#ed333b`.
    Red2,
    /// `red-3`, `#e01b24`: error and destructive in the light style.
    Red3,
    /// `red-4`, `#c01c28`: error and destructive in the dark style.
    Red4,
    /// `red-5`, `#a51d2d`.
    Red5,
    /// `purple-1`, `#dc8add`.
    Purple1,
    /// `purple-2`, `#c061cb`.
    Purple2,
    /// `purple-3`, `#9141ac`: the purple accent's own.
    Purple3,
    /// `purple-4`, `#813d9c`.
    Purple4,
    /// `purple-5`, `#613583`.
    Purple5,
    /// `brown-1`, `#cdab8f`.
    Brown1,
    /// `brown-2`, `#b5835a`.
    Brown2,
    /// `brown-3`, `#986a44`.
    Brown3,
    /// `brown-4`, `#865e3c`.
    Brown4,
    /// `brown-5`, `#63452c`.
    Brown5,
    /// `light-1`, `#ffffff`.
    Light1,
    /// `light-2`, `#f6f5f4`.
    Light2,
    /// `light-3`, `#deddda`.
    Light3,
    /// `light-4`, `#c0bfbc`.
    Light4,
    /// `light-5`, `#9a9996`.
    Light5,
    /// `dark-1`, `#77767b`.
    Dark1,
    /// `dark-2`, `#5e5c64`.
    Dark2,
    /// `dark-3`, `#3d3846`.
    Dark3,
    /// `dark-4`, `#241f31`: [`BACKGROUND`]'s colour.
    Dark4,
    /// `dark-5`, `#000000`.
    Dark5,
}

impl Swatch {
    /// Every named colour, in libadwaita's order: by hue, then from the
    /// lightest step to the darkest.
    pub const ALL: [Self; 45] = [
        Self::Blue1,
        Self::Blue2,
        Self::Blue3,
        Self::Blue4,
        Self::Blue5,
        Self::Green1,
        Self::Green2,
        Self::Green3,
        Self::Green4,
        Self::Green5,
        Self::Yellow1,
        Self::Yellow2,
        Self::Yellow3,
        Self::Yellow4,
        Self::Yellow5,
        Self::Orange1,
        Self::Orange2,
        Self::Orange3,
        Self::Orange4,
        Self::Orange5,
        Self::Red1,
        Self::Red2,
        Self::Red3,
        Self::Red4,
        Self::Red5,
        Self::Purple1,
        Self::Purple2,
        Self::Purple3,
        Self::Purple4,
        Self::Purple5,
        Self::Brown1,
        Self::Brown2,
        Self::Brown3,
        Self::Brown4,
        Self::Brown5,
        Self::Light1,
        Self::Light2,
        Self::Light3,
        Self::Light4,
        Self::Light5,
        Self::Dark1,
        Self::Dark2,
        Self::Dark3,
        Self::Dark4,
        Self::Dark5,
    ];

    /// The colour's word: libadwaita's name of it, as its CSS variable
    /// `--<word>` has it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Blue1 => "blue-1",
            Self::Blue2 => "blue-2",
            Self::Blue3 => "blue-3",
            Self::Blue4 => "blue-4",
            Self::Blue5 => "blue-5",
            Self::Green1 => "green-1",
            Self::Green2 => "green-2",
            Self::Green3 => "green-3",
            Self::Green4 => "green-4",
            Self::Green5 => "green-5",
            Self::Yellow1 => "yellow-1",
            Self::Yellow2 => "yellow-2",
            Self::Yellow3 => "yellow-3",
            Self::Yellow4 => "yellow-4",
            Self::Yellow5 => "yellow-5",
            Self::Orange1 => "orange-1",
            Self::Orange2 => "orange-2",
            Self::Orange3 => "orange-3",
            Self::Orange4 => "orange-4",
            Self::Orange5 => "orange-5",
            Self::Red1 => "red-1",
            Self::Red2 => "red-2",
            Self::Red3 => "red-3",
            Self::Red4 => "red-4",
            Self::Red5 => "red-5",
            Self::Purple1 => "purple-1",
            Self::Purple2 => "purple-2",
            Self::Purple3 => "purple-3",
            Self::Purple4 => "purple-4",
            Self::Purple5 => "purple-5",
            Self::Brown1 => "brown-1",
            Self::Brown2 => "brown-2",
            Self::Brown3 => "brown-3",
            Self::Brown4 => "brown-4",
            Self::Brown5 => "brown-5",
            Self::Light1 => "light-1",
            Self::Light2 => "light-2",
            Self::Light3 => "light-3",
            Self::Light4 => "light-4",
            Self::Light5 => "light-5",
            Self::Dark1 => "dark-1",
            Self::Dark2 => "dark-2",
            Self::Dark3 => "dark-3",
            Self::Dark4 => "dark-4",
            Self::Dark5 => "dark-5",
        }
    }

    /// The colour in sRGB bytes, as libadwaita 1.7.6's stylesheet states
    /// it.
    #[must_use]
    pub const fn srgb(self) -> [u8; 3] {
        match self {
            Self::Blue1 => [0x99, 0xc1, 0xf1],
            Self::Blue2 => [0x62, 0xa0, 0xea],
            Self::Blue3 => [0x35, 0x84, 0xe4],
            Self::Blue4 => [0x1c, 0x71, 0xd8],
            Self::Blue5 => [0x1a, 0x5f, 0xb4],
            Self::Green1 => [0x8f, 0xf0, 0xa4],
            Self::Green2 => [0x57, 0xe3, 0x89],
            Self::Green3 => [0x33, 0xd1, 0x7a],
            Self::Green4 => [0x2e, 0xc2, 0x7e],
            Self::Green5 => [0x26, 0xa2, 0x69],
            Self::Yellow1 => [0xf9, 0xf0, 0x6b],
            Self::Yellow2 => [0xf8, 0xe4, 0x5c],
            Self::Yellow3 => [0xf6, 0xd3, 0x2d],
            Self::Yellow4 => [0xf5, 0xc2, 0x11],
            Self::Yellow5 => [0xe5, 0xa5, 0x0a],
            Self::Orange1 => [0xff, 0xbe, 0x6f],
            Self::Orange2 => [0xff, 0xa3, 0x48],
            Self::Orange3 => [0xff, 0x78, 0x00],
            Self::Orange4 => [0xe6, 0x61, 0x00],
            Self::Orange5 => [0xc6, 0x46, 0x00],
            Self::Red1 => [0xf6, 0x61, 0x51],
            Self::Red2 => [0xed, 0x33, 0x3b],
            Self::Red3 => [0xe0, 0x1b, 0x24],
            Self::Red4 => [0xc0, 0x1c, 0x28],
            Self::Red5 => [0xa5, 0x1d, 0x2d],
            Self::Purple1 => [0xdc, 0x8a, 0xdd],
            Self::Purple2 => [0xc0, 0x61, 0xcb],
            Self::Purple3 => [0x91, 0x41, 0xac],
            Self::Purple4 => [0x81, 0x3d, 0x9c],
            Self::Purple5 => [0x61, 0x35, 0x83],
            Self::Brown1 => [0xcd, 0xab, 0x8f],
            Self::Brown2 => [0xb5, 0x83, 0x5a],
            Self::Brown3 => [0x98, 0x6a, 0x44],
            Self::Brown4 => [0x86, 0x5e, 0x3c],
            Self::Brown5 => [0x63, 0x45, 0x2c],
            Self::Light1 => [0xff, 0xff, 0xff],
            Self::Light2 => [0xf6, 0xf5, 0xf4],
            Self::Light3 => [0xde, 0xdd, 0xda],
            Self::Light4 => [0xc0, 0xbf, 0xbc],
            Self::Light5 => [0x9a, 0x99, 0x96],
            Self::Dark1 => [0x77, 0x76, 0x7b],
            Self::Dark2 => [0x5e, 0x5c, 0x64],
            Self::Dark3 => [0x3d, 0x38, 0x46],
            Self::Dark4 => [0x24, 0x1f, 0x31],
            Self::Dark5 => [0x00, 0x00, 0x00],
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Accent, BACKGROUND, Swatch};

    /// Verifies: M22.505. Technique: exhaustive. Oracle: invariant (one
    /// place for each colour: no colour's bytes are written twice in the
    /// crate's code; an accent that is a named colour is that colour).
    #[test]
    fn each_colour_is_written_in_one_place() {
        let source = include_str!("lib.rs");
        let code = source.split("#[cfg(test)]").next().unwrap_or(source);
        let mut written = BTreeSet::new();
        for bytes in code.split("[0x").skip(1) {
            let bytes = bytes.split(']').next().unwrap_or(bytes);
            assert!(written.insert(bytes), "[0x{bytes}] is written twice");
        }
        assert_eq!(written.len(), 7 + 45 + 1);
        assert_eq!(Accent::Blue.srgb(), Swatch::Blue3.srgb());
        assert_eq!(Accent::Purple.srgb(), Swatch::Purple3.srgb());
    }

    #[test]
    fn every_accent_is_found_by_its_word_in_libadwaita_s_order() {
        for accent in Accent::ALL {
            assert_eq!(Accent::of_word(accent.word()), Some(accent));
        }
        let words: Vec<&str> = Accent::ALL.into_iter().map(Accent::word).collect();
        assert_eq!(
            words,
            [
                "blue", "teal", "green", "yellow", "orange", "red", "pink", "purple", "slate"
            ]
        );
    }

    #[test]
    fn a_word_of_another_case_or_of_no_accent_is_none() {
        for word in ["Blue", "BLUE", " blue", "blue ", "", "accent", "grey"] {
            assert_eq!(Accent::of_word(word), None, "{word:?}");
        }
    }

    #[test]
    fn the_default_accent_is_the_one_gsettings_names_by_default() {
        // gsettings-desktop-schemas 47's `accent-color` defaults to 'blue',
        // libadwaita's first accent, GNOME's blue 3.
        assert_eq!(Accent::DEFAULT.word(), "blue");
        assert_eq!(Accent::ALL[0], Accent::DEFAULT);
        assert_eq!(Accent::DEFAULT.srgb(), [0x35, 0x84, 0xe4]);
    }

    #[test]
    fn each_accent_has_a_colour_of_its_own() {
        let mut colours: Vec<[u8; 3]> = Accent::ALL.into_iter().map(Accent::srgb).collect();
        colours.sort_unstable();
        colours.dedup();
        assert_eq!(colours.len(), Accent::ALL.len());
    }

    /// Verifies: M22.505. Technique: exhaustive. Oracle: specification
    /// (libadwaita's nine hues in five steps, in its order).
    #[test]
    fn every_named_colour_is_its_hue_and_step_in_libadwaita_s_order() {
        let hues = [
            "blue", "green", "yellow", "orange", "red", "purple", "brown", "light", "dark",
        ];
        let words: Vec<String> = hues
            .iter()
            .flat_map(|hue| (1..=5).map(move |step| format!("{hue}-{step}")))
            .collect();
        let named: Vec<&str> = Swatch::ALL.into_iter().map(Swatch::word).collect();
        assert_eq!(named, words);
    }

    /// Verifies: M22.505. Technique: partition. Oracle: reference
    /// (libadwaita 1.7.6's base.css `:root`; atomos-style's differential
    /// test holds all 45).
    #[test]
    fn the_named_colours_are_libadwaita_s_bytes() {
        // A light and a dark of the hues, black and white, and the
        // background the desktop draws where no window is.
        assert_eq!(Swatch::Blue1.srgb(), [0x99, 0xc1, 0xf1]);
        assert_eq!(Swatch::Red3.srgb(), [0xe0, 0x1b, 0x24]);
        assert_eq!(Swatch::Dark5.srgb(), [0, 0, 0]);
        assert_eq!(Swatch::Light1.srgb(), [0xff, 0xff, 0xff]);
        assert_eq!(BACKGROUND, [0x24, 0x1f, 0x31]);
        let mut colours: Vec<[u8; 3]> = Swatch::ALL.into_iter().map(Swatch::srgb).collect();
        colours.sort_unstable();
        colours.dedup();
        assert_eq!(colours.len(), Swatch::ALL.len());
    }

    /// Any word: half of them an accent's, the rest any text.
    fn words() -> impl Strategy<Value = String> {
        prop_oneof![
            proptest::sample::select(Accent::ALL.map(Accent::word).to_vec())
                .prop_map(str::to_owned),
            "\\PC{0,12}",
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// A word is an accent's exactly where that accent's word is it.
        #[test]
        fn a_word_is_an_accent_s_exactly_where_it_is_that_accent_s_word(word in words()) {
            match Accent::of_word(&word) {
                Some(accent) => prop_assert_eq!(accent.word(), word.as_str()),
                None => prop_assert!(Accent::ALL.iter().all(|accent| accent.word() != word)),
            }
        }
    }
}
