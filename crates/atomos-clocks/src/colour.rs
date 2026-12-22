// SPDX-License-Identifier: GPL-3.0-or-later

//! The label colours of the alarms, stopwatches and timers (new in the
//! port, the owner, 2026-12-22; decision 0267): the model's
//! [`Colour`], which is one of libadwaita's nine accent colours, drawn by
//! the kit's palette ([`atomos_desktop_kit::colour`]) -- a row's title in
//! the colour and a small round swatch before it, legible in the light
//! and the dark style alike -- its name in the person's language, and the
//! combo row each of the three dialogs chooses one with.
//!
//! A colour is never all a row says: the title and the time say what the
//! item is, the colour only helps to find it (WCAG 2.2, 1.4.1).

use adw::prelude::*;
use atomos_clocks_model::colour::Colour;
use atomos_gettext::Message;

use crate::messages;

/// libadwaita's accent colour a colour is.
#[must_use]
pub fn accent(colour: Colour) -> adw::AccentColor {
    match colour {
        Colour::Blue => adw::AccentColor::Blue,
        Colour::Teal => adw::AccentColor::Teal,
        Colour::Green => adw::AccentColor::Green,
        Colour::Yellow => adw::AccentColor::Yellow,
        Colour::Orange => adw::AccentColor::Orange,
        Colour::Red => adw::AccentColor::Red,
        Colour::Pink => adw::AccentColor::Pink,
        Colour::Purple => adw::AccentColor::Purple,
        Colour::Slate => adw::AccentColor::Slate,
    }
}

/// The name of a colour, or of none.
#[must_use]
pub const fn name(colour: Option<Colour>) -> Message {
    match colour {
        None => messages::NO_COLOUR,
        Some(Colour::Blue) => messages::BLUE,
        Some(Colour::Teal) => messages::TEAL,
        Some(Colour::Green) => messages::GREEN,
        Some(Colour::Yellow) => messages::YELLOW,
        Some(Colour::Orange) => messages::ORANGE,
        Some(Colour::Red) => messages::RED,
        Some(Colour::Pink) => messages::PINK,
        Some(Colour::Purple) => messages::PURPLE,
        Some(Colour::Slate) => messages::SLATE,
    }
}

/// Draws `widget`'s `coloured` title and `colour-swatch` in `colour`, or
/// in none.
pub fn apply(widget: &impl IsA<gtk::Widget>, colour: Option<Colour>) {
    atomos_desktop_kit::colour::apply(widget, colour.map(accent));
}

/// The choices of a dialog's colour row, in its order: none, then the
/// palette's.
fn choices() -> Vec<Option<Colour>> {
    std::iter::once(None)
        .chain(Colour::ALL.into_iter().map(Some))
        .collect()
}

/// Makes `row` a chooser of the colours: each choice its swatch and its
/// name, none chosen at first.
pub fn furnish(row: &adw::ComboRow) {
    let words: Vec<&str> = choices()
        .into_iter()
        .map(|colour| colour.map_or("", Colour::word))
        .collect();
    row.set_model(Some(&gtk::StringList::new(&words)));
    row.set_expression(Some(&gtk::ClosureExpression::new::<String>(
        &[] as &[gtk::Expression],
        glib::closure_local!(|choice: gtk::StringObject| {
            messages::translated(name(Colour::of_word(&choice.string())))
        }),
    )));
    let factory = gtk::SignalListItemFactory::new();
    // Each choice drawn by expressions of its list item's string, which
    // follow the item the list binds it to.
    factory.connect_setup(|_, item| {
        let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
            return;
        };
        let word = item
            .property_expression("item")
            .chain_property::<gtk::StringObject>("string");
        let swatch = gtk::Box::builder()
            .valign(gtk::Align::Center)
            .css_classes(["colour-swatch"])
            .build();
        word.chain_closure::<bool>(glib::closure_local!(
            |_: Option<glib::Object>, word: String| { Colour::of_word(&word).is_some() }
        ))
        .bind(&swatch, "visible", gtk::Widget::NONE);
        let label = gtk::Label::builder().xalign(0.0).build();
        word.chain_closure::<String>(glib::closure_local!(
            |_: Option<glib::Object>, word: String| {
                messages::translated(name(Colour::of_word(&word)))
            }
        ))
        .bind(&label, "label", gtk::Widget::NONE);
        let shown = gtk::Box::builder().spacing(9).build();
        word.chain_closure::<Vec<String>>(glib::closure_local!(
            |_: Option<glib::Object>, word: String| {
                Colour::of_word(&word)
                    .and_then(|colour| atomos_desktop_kit::colour::class(accent(colour)))
                    .into_iter()
                    .collect::<Vec<String>>()
            }
        ))
        .bind(&shown, "css-classes", gtk::Widget::NONE);
        shown.append(&swatch);
        shown.append(&label);
        item.set_child(Some(&shown));
    });
    row.set_factory(Some(&factory));
    choose(row, None);
}

/// The colour `row` holds chosen.
#[must_use]
pub fn chosen(row: &adw::ComboRow) -> Option<Colour> {
    choices()
        .get(usize::try_from(row.selected()).unwrap_or(usize::MAX))
        .copied()
        .flatten()
}

/// Chooses `colour` in `row`.
pub fn choose(row: &adw::ComboRow, colour: Option<Colour>) {
    let position = choices()
        .iter()
        .position(|choice| *choice == colour)
        .unwrap_or_default();
    row.set_selected(u32::try_from(position).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use atomos_clocks_model::colour::Colour;

    use super::{accent, choices, name};

    #[test]
    fn every_colour_is_the_kit_s_accent_colour_of_its_word() {
        for colour in Colour::ALL {
            assert_eq!(
                atomos_desktop_kit::colour::of_word(colour.word()),
                Some(accent(colour))
            );
        }
    }

    #[test]
    fn the_choices_are_none_then_the_palette_each_named_once() {
        let choices = choices();
        assert_eq!(choices.len(), Colour::ALL.len() + 1);
        assert_eq!(choices[0], None);
        let mut names: Vec<&str> = choices
            .iter()
            .map(|colour| name(*colour).identifier)
            .collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), choices.len());
    }
}
