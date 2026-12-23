// SPDX-License-Identifier: Apache-2.0

//! Label colours: the colour a person may give an item they name -- an
//! alarm, a stopwatch, a timer -- from libadwaita's nine accent colours
//! (`AdwAccentColor`, libadwaita 1.6), the palette GNOME's own accent
//! setting offers, so that no app invents colours of its own (the
//! desktop's rulebook, R23.16).
//!
//! The palette is the leaf crate `atomos-label-colour`'s [`Colour`], which
//! an app's model keeps by its word and the shell's model reads from a
//! provider's live item; each is libadwaita's accent colour of its word,
//! its CSS variable `--accent-<word>`. An app marks the widget that shows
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

use atomos_label_colour::Colour;
use gtk::prelude::*;

/// The prefix of a colour's style class.
const CLASS: &str = "colour-";

/// The kit's colours' stylesheet, a part of the kit's own
/// ([`crate::program::STYLESHEET`]), for a process of the desktop that is
/// no app of the kit's and draws a label colour: the shell, which shows a
/// provider's live item in its colour.
pub const STYLESHEET: &str = include_str!("../data/colour.css");

/// Marks `widget` with `colour`, or with none: it is left with the style
/// class of that colour alone, and with none of another's.
pub fn apply(widget: &impl IsA<gtk::Widget>, colour: Option<Colour>) {
    let widget = widget.as_ref();
    for known in Colour::ALL {
        widget.remove_css_class(&class(known));
    }
    if let Some(colour) = colour {
        widget.add_css_class(&class(colour));
    }
}

/// The style class of `colour`, which [`apply`] marks a widget with.
#[must_use]
pub fn class(colour: Colour) -> String {
    format!("{CLASS}{}", colour.word())
}

#[cfg(test)]
mod tests {
    use atomos_label_colour::Colour;

    use super::class;

    #[test]
    fn every_colour_s_class_is_of_its_word() {
        assert_eq!(class(Colour::Teal), "colour-teal");
        for colour in Colour::ALL {
            assert_eq!(class(colour), format!("colour-{}", colour.word()));
        }
    }
}
