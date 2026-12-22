// SPDX-License-Identifier: Apache-2.0

//! Label colours: the colour a person may give an item they name -- an
//! alarm, a stopwatch, a timer -- from libadwaita's nine accent colours
//! (`AdwAccentColor`, libadwaita 1.6), the palette GNOME's own accent
//! setting offers, so that no app invents colours of its own (the
//! desktop's rulebook, R23.16).
//!
//! An app keeps a colour by its [`word`] and marks the widget that shows
//! the item with it, [`apply`]: the style class `colour-<word>`. Inside
//! it, a widget with the class `coloured` -- the item's title -- is
//! written in the colour, and one with the class `colour-swatch` is a
//! small round mark filled with it. Both take libadwaita's *standalone*
//! form of the colour, `oklab(from <colour> var(--standalone-color-oklab))`
//! -- its Oklab lightness held to 0.5 at most in the light style and 0.85
//! at least in the dark one, as libadwaita writes its own accent as text --
//! so that a title keeps a contrast of 4.5:1 at least (WCAG 2.2, 1.4.3)
//! on the window, a view, a card in the window and a dialog, and a swatch
//! 3:1 at least (1.4.11) on those and on a card in a dialog, in both
//! styles, which the kit's tests hold. A coloured title is not written on
//! a card inside a dialog: there libadwaita's red reaches 4.1:1 in the
//! dark style.
//! A colour is never the only carrier of a meaning (WCAG 2.2, 1.4.1): the
//! item keeps its name.

use gtk::prelude::*;

/// The colours, in libadwaita's order.
pub const PALETTE: [adw::AccentColor; 9] = [
    adw::AccentColor::Blue,
    adw::AccentColor::Teal,
    adw::AccentColor::Green,
    adw::AccentColor::Yellow,
    adw::AccentColor::Orange,
    adw::AccentColor::Red,
    adw::AccentColor::Pink,
    adw::AccentColor::Purple,
    adw::AccentColor::Slate,
];

/// The words of the colours, in [`PALETTE`]'s order: libadwaita's names,
/// as its CSS variables `--accent-<word>` have them.
const WORDS: [&str; 9] = [
    "blue", "teal", "green", "yellow", "orange", "red", "pink", "purple", "slate",
];

/// The prefix of a colour's style class.
const CLASS: &str = "colour-";

/// The word of a colour, which an app keeps it by; none for a colour a
/// later libadwaita added, which is not in [`PALETTE`].
#[must_use]
pub fn word(colour: adw::AccentColor) -> Option<&'static str> {
    PALETTE
        .iter()
        .position(|known| *known == colour)
        .map(|index| WORDS[index])
}

/// The colour of a word; none for a word no colour has.
#[must_use]
pub fn of_word(word: &str) -> Option<adw::AccentColor> {
    WORDS
        .iter()
        .position(|known| *known == word)
        .map(|index| PALETTE[index])
}

/// Marks `widget` with `colour`, or with none: it is left with the style
/// class of that colour alone, and with none of another's.
pub fn apply(widget: &impl IsA<gtk::Widget>, colour: Option<adw::AccentColor>) {
    let widget = widget.as_ref();
    for known in WORDS {
        widget.remove_css_class(&format!("{CLASS}{known}"));
    }
    if let Some(class) = colour.and_then(class) {
        widget.add_css_class(&class);
    }
}

/// The style class of `colour`, which [`apply`] marks a widget with; none
/// for a colour outside the palette.
#[must_use]
pub fn class(colour: adw::AccentColor) -> Option<String> {
    word(colour).map(|word| format!("{CLASS}{word}"))
}

#[cfg(test)]
mod tests {
    use super::{PALETTE, WORDS, class, of_word, word};

    #[test]
    fn every_colour_is_found_by_its_word() {
        for colour in PALETTE {
            let named = word(colour).unwrap_or_else(|| panic!("{colour:?} has a word"));
            assert_eq!(of_word(named), Some(colour));
        }
        assert_eq!(word(adw::AccentColor::__Unknown(99)), None);
        assert_eq!(
            class(adw::AccentColor::Teal).as_deref(),
            Some("colour-teal")
        );
        assert_eq!(class(adw::AccentColor::__Unknown(99)), None);
        assert_eq!(of_word("magenta"), None);
        assert_eq!(WORDS.len(), PALETTE.len());
    }
}
