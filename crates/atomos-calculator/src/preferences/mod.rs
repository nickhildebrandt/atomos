// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-preferences.vala`; ported to Rust, the result format
//! moved here from the primary menu, the angle unit and word size a workspace's.
//!
//! The preferences: the result format, the digits after the radix,
//! trailing zeroes and digit groups, each written to the settings at once
//! and followed by every tab (GNOME Calculator's
//! `MathPreferencesDialog`, `src/math-preferences.vala`; its currency rows
//! are not ported). The result format was upstream's primary menu's radio
//! items, which a primary menu has none of (the rulebook, R23.2); its row
//! shows upstream's menu messages without their access keys, so that their
//! translations apply.
//!
//! Upstream's angle unit and word size rows are a workspace's here, chosen
//! in the views that use them -- the Scientific view's angle key, the
//! Programming view's word size menu -- and kept with the workspace
//! (roadmap M12.54): the preferences are the person's, the same in every
//! tab.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::settings::{NumberFormat, keys};

glib::wrapper! {
    /// The preferences dialog.
    pub struct Preferences(ObjectSubclass<imp::Preferences>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl Preferences {
    /// The preferences of the settings.
    #[must_use]
    pub fn new(settings: &gio::Settings) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.number_format
            .set_expression(Some(gtk::ClosureExpression::new::<String>(
                gtk::Expression::NONE,
                glib::closure_local!(|item: gtk::StringObject| without_access_key(&item.string())),
            )));
        settings
            .bind(keys::NUMBER_FORMAT, &*imp.number_format, "selected")
            .mapping(|word, _| Some(NumberFormat::of_word(word.str()?).position().to_value()))
            .set_mapping(|position, _| {
                Some(NumberFormat::at(position.get().ok()?).word().to_variant())
            })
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
