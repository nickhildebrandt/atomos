// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's colours: libadwaita's nine accent colours, one
//! type, [`Accent`], by their words and their bytes, which the portal
//! tells apps; and what the compositor draws without GTK -- the background
//! where no window is, the overview's backdrop, and in the accent the
//! border of the workspace shown in its strip. Each colour's bytes are its
//! red, green and blue in sRGB, a byte each, as a screen's picture holds
//! it.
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
            Self::Blue => [0x35, 0x84, 0xe4],
            Self::Teal => [0x21, 0x90, 0xa4],
            Self::Green => [0x3a, 0x94, 0x4a],
            Self::Yellow => [0xc8, 0x88, 0x00],
            Self::Orange => [0xed, 0x5b, 0x00],
            Self::Red => [0xe6, 0x2d, 0x42],
            Self::Pink => [0xd5, 0x61, 0x99],
            Self::Purple => [0x91, 0x41, 0xac],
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
/// `#241f31`, the darkest colour of GNOME's default background.
pub const BACKGROUND: [u8; 3] = [0x24, 0x1f, 0x31];

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Accent;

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
