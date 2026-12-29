// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The label colours of the alarms, stopwatches and timers (new in the
//! port, the owner, 2026-12-22; decision 0267): the desktop's
//! [`Accent`], which is one of libadwaita's nine accent colours, drawn by
//! the kit ([`atomos_desktop_kit::colour`]) -- a row's title in
//! the colour and a small round swatch before it, legible in the light
//! and the dark style alike -- its name in the person's language, and the
//! combo row each of the three dialogs chooses one with.
//!
//! A colour is never all a row says: the title and the time say what the
//! item is, the colour only helps to find it (WCAG 2.2, 1.4.1).

use adw::prelude::*;
use atomos_gettext::Message;
use atomos_palette::Accent;

use crate::messages;

/// The name of a colour, or of none.
#[must_use]
pub const fn name(colour: Option<Accent>) -> Message {
    match colour {
        None => messages::NO_COLOUR,
        Some(Accent::Blue) => messages::BLUE,
        Some(Accent::Teal) => messages::TEAL,
        Some(Accent::Green) => messages::GREEN,
        Some(Accent::Yellow) => messages::YELLOW,
        Some(Accent::Orange) => messages::ORANGE,
        Some(Accent::Red) => messages::RED,
        Some(Accent::Pink) => messages::PINK,
        Some(Accent::Purple) => messages::PURPLE,
        Some(Accent::Slate) => messages::SLATE,
    }
}

/// The choices of a dialog's colour row, in its order: none, then the
/// palette's.
fn choices() -> Vec<Option<Accent>> {
    std::iter::once(None)
        .chain(Accent::ALL.into_iter().map(Some))
        .collect()
}

/// Makes `row` a chooser of the colours: each choice its swatch and its
/// name, none chosen at first.
pub fn furnish(row: &adw::ComboRow) {
    let words: Vec<&str> = choices()
        .into_iter()
        .map(|colour| colour.map_or("", Accent::word))
        .collect();
    row.set_model(Some(&gtk::StringList::new(&words)));
    row.set_expression(Some(&gtk::ClosureExpression::new::<String>(
        &[] as &[gtk::Expression],
        glib::closure_local!(|choice: gtk::StringObject| {
            messages::translated(name(Accent::of_word(&choice.string())))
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
            |_: Option<glib::Object>, word: String| { Accent::of_word(&word).is_some() }
        ))
        .bind(&swatch, "visible", gtk::Widget::NONE);
        let label = gtk::Label::builder().xalign(0.0).build();
        word.chain_closure::<String>(glib::closure_local!(
            |_: Option<glib::Object>, word: String| {
                messages::translated(name(Accent::of_word(&word)))
            }
        ))
        .bind(&label, "label", gtk::Widget::NONE);
        let shown = gtk::Box::builder().spacing(9).build();
        word.chain_closure::<Vec<String>>(glib::closure_local!(
            |_: Option<glib::Object>, word: String| {
                Accent::of_word(&word)
                    .map(atomos_desktop_kit::colour::class)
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
pub fn chosen(row: &adw::ComboRow) -> Option<Accent> {
    choices()
        .get(usize::try_from(row.selected()).unwrap_or(usize::MAX))
        .copied()
        .flatten()
}

/// Chooses `colour` in `row`.
pub fn choose(row: &adw::ComboRow, colour: Option<Accent>) {
    let position = choices()
        .iter()
        .position(|choice| *choice == colour)
        .unwrap_or_default();
    row.set_selected(u32::try_from(position).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use atomos_palette::Accent;

    use super::{choices, name};

    #[test]
    fn the_choices_are_none_then_the_palette_each_named_once() {
        let choices = choices();
        assert_eq!(choices.len(), Accent::ALL.len() + 1);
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
