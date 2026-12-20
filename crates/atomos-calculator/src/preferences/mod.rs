// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences: the result format, the digits after the radix,
//! trailing zeroes, digit groups, the angle unit and the word size, each
//! written to the settings at once (GNOME Calculator 51.1's
//! `MathPreferencesDialog`, `src/math-preferences.vala`; its currency rows
//! are not ported). The result format was upstream's primary menu's radio
//! items, which a primary menu has none of (the rulebook, R23.2); its row
//! shows upstream's menu messages without their access keys, so that their
//! translations apply.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::equation::Equation;
use crate::settings::{AngleUnits, NumberFormat, WORD_SIZES, keys};

glib::wrapper! {
    /// The preferences dialog.
    pub struct Preferences(ObjectSubclass<imp::Preferences>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl Preferences {
    /// The preferences of the settings, the result format, the angle unit
    /// and the word size through the equation, which the settings follow.
    #[must_use]
    pub fn new(settings: &gio::Settings, equation: &Equation) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.number_format
            .set_expression(Some(gtk::ClosureExpression::new::<String>(
                gtk::Expression::NONE,
                glib::closure_local!(|item: gtk::StringObject| without_access_key(&item.string())),
            )));
        equation
            .bind_property("number-format", &*imp.number_format, "selected")
            .transform_to(|_, format: NumberFormat| Some(format.position()))
            .transform_from(|_, position: u32| Some(NumberFormat::at(position)))
            .bidirectional()
            .sync_create()
            .build();
        settings
            .bind(keys::ACCURACY, &*imp.decimals, "value")
            .build();
        settings
            .bind(keys::SHOW_ZEROES, &*imp.trailing_zeroes, "active")
            .build();
        settings
            .bind(keys::SHOW_THOUSANDS, &*imp.thousands_separators, "active")
            .build();
        equation
            .bind_property("angle-units", &*imp.angle_units, "selected")
            .transform_to(|_, units: AngleUnits| Some(units.position()))
            .transform_from(|_, position: u32| Some(AngleUnits::at(position)))
            .bidirectional()
            .sync_create()
            .build();
        equation
            .bind_property("word-size", &*imp.word_size, "selected")
            .transform_to(|_, size: u32| Some(size_position(size)))
            .transform_from(|_, position: u32| Some(size_at(position)))
            .bidirectional()
            .sync_create()
            .build();
        dialog
    }
}

/// A menu item's label as a list shows it, without its access key: the
/// underscore before the key taken out (`_Fixed`, Czech's `In\u{17e}_en\u{fd}rsk\u{fd}`),
/// and where the key is written apart in brackets, as Chinese, Japanese and
/// Korean translations write it (`\u{81ea}\u{52a8}(_A)`), the brackets with it. A doubled
/// underscore is one underscore, as GTK reads it.
#[must_use]
pub fn without_access_key(label: &str) -> String {
    if let Some(start) = label.find("(_") {
        let mut rest = label[start + 2..].chars();
        if let (Some(key), Some(')')) = (rest.next(), rest.next()) {
            let end = start + 2 + key.len_utf8() + 1;
            return format!("{}{}", label[..start].trim_end(), &label[end..]);
        }
    }
    let mut shown = String::with_capacity(label.len());
    let mut characters = label.chars();
    while let Some(character) = characters.next() {
        if character == '_' {
            shown.extend(characters.next());
        } else {
            shown.push(character);
        }
    }
    shown
}

/// The word size of a row of the list; the largest past the last.
fn size_at(position: u32) -> u32 {
    let index = usize::try_from(position).unwrap_or(usize::MAX);
    let size = WORD_SIZES
        .get(index)
        .unwrap_or(&WORD_SIZES[WORD_SIZES.len() - 1]);
    u32::try_from(*size).unwrap_or(64)
}

/// A word size's row in the list, the last where it is none of them.
fn size_position(size: u32) -> u32 {
    let position = WORD_SIZES
        .iter()
        .position(|known| u32::try_from(*known).ok() == Some(size));
    u32::try_from(position.unwrap_or(WORD_SIZES.len() - 1)).unwrap_or(0)
}
