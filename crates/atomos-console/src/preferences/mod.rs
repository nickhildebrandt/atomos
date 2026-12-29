// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/preferences/kgx-preferences-window.c`; ported to Rust, GTK's font
//! dialog in place of upstream's font picker.
//!
//! The preferences (upstream's `KgxPreferencesWindow`,
//! `src/preferences/kgx-preferences-window.c`): the font, the scrollback
//! and the bell, each written the moment it is changed (R8.3). The custom
//! font is chosen with GTK's font dialog, which lists monospaced families
//! only, in place of upstream's own font picker.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::messages::{self, translated};
use crate::settings::keys;
use crate::window::Window;

glib::wrapper! {
    /// The Console's preferences.
    pub struct Preferences(ObjectSubclass<imp::Preferences>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// Shows the preferences over `window` (the program's `preferences`).
pub fn present(window: &gtk::Window) {
    if let Some(window) = window.downcast_ref::<Window>() {
        Preferences::new(&window.settings()).present(Some(window));
    }
}

impl Preferences {
    /// The preferences of `settings`.
    #[must_use]
    pub fn new(settings: &gio::Settings) -> Self {
        glib::Object::builder()
            .property("settings", settings)
            .build()
    }

    /// Binds the rows to the settings.
    fn bind(&self) {
        let imp = self.imp();
        let settings = self.settings();
        settings
            .bind(keys::USE_SYSTEM_FONT, &imp.system_font.get(), "active")
            .build();
        settings
            .bind(
                keys::IGNORE_SCROLLBACK_LIMIT,
                &imp.unlimited_scrollback.get(),
                "active",
            )
            .build();
        settings
            .bind(
                keys::IGNORE_SCROLLBACK_LIMIT,
                &imp.scrollback_lines.get(),
                "sensitive",
            )
            .get()
            .invert_boolean()
            .build();
        settings
            .bind(keys::SCROLLBACK_LINES, &imp.scrollback_lines.get(), "value")
            // The row's sensitivity is the unlimited switch's, not the
            // key's writability.
            .flags(gio::SettingsBindFlags::DEFAULT | gio::SettingsBindFlags::NO_SENSITIVITY)
            .mapping(|variant, _| {
                // The key's range, 0 to 800000, is exact in an f64.
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "the key's range is exact in an f64"
                )]
                variant.get::<i64>().map(|lines| (lines as f64).to_value())
            })
            .set_mapping(|value, _| {
                value.get::<f64>().ok().map(|lines| {
                    // The row's adjustment holds it within the key's range.
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "the row's adjustment bounds the value to the key's range"
                    )]
                    let lines = lines.round() as i64;
                    lines.to_variant()
                })
            })
            .build();
        settings
            .bind(keys::AUDIBLE_BELL, &imp.audible_bell.get(), "active")
            .build();
        settings
            .bind(keys::VISUAL_BELL, &imp.visual_bell.get(), "active")
            .build();
        // The row activates its action, whose state is its sensitivity.
        settings.connect_changed(
            Some(keys::USE_SYSTEM_FONT),
            glib::clone!(
                #[weak(rename_to = preferences)]
                self,
                move |settings, key| {
                    preferences.action_set_enabled("prefs.select-font", !settings.boolean(key));
                }
            ),
        );
        self.action_set_enabled(
            "prefs.select-font",
            !settings.boolean(keys::USE_SYSTEM_FONT),
        );
        settings.connect_changed(
            Some(keys::CUSTOM_FONT),
            glib::clone!(
                #[weak(rename_to = preferences)]
                self,
                move |_, _| preferences.font_shown()
            ),
        );
        self.font_shown();
    }

    /// Shows the custom font's name, in the font; "No Font Set" where none
    /// is.
    fn font_shown(&self) {
        let label = self.imp().font_label.get();
        let font = self.settings().string(keys::CUSTOM_FONT);
        if font.is_empty() {
            label.set_label(&translated(messages::NO_FONT, &[] as &[&str]));
            label.set_attributes(None);
            return;
        }
        let description = gtk::pango::FontDescription::from_string(&font);
        let attributes = gtk::pango::AttrList::new();
        attributes.insert(gtk::pango::AttrFontDesc::new(&description));
        label.set_label(&font);
        label.set_attributes(Some(&attributes));
    }

    /// Lets the person choose the custom font among the monospaced ones.
    async fn select_font(&self) {
        let filter = gtk::CustomFilter::new(|item| {
            item.downcast_ref::<gtk::pango::FontFamily>()
                .is_some_and(gtk::pango::FontFamily::is_monospace)
                || item
                    .downcast_ref::<gtk::pango::FontFace>()
                    .is_some_and(|face| face.family().is_monospace())
        });
        let dialog = gtk::FontDialog::builder()
            .modal(true)
            .filter(&filter)
            .build();
        let settings = self.settings();
        let current = settings.string(keys::CUSTOM_FONT);
        let initial =
            (!current.is_empty()).then(|| gtk::pango::FontDescription::from_string(&current));
        let window = self.root().and_downcast::<gtk::Window>();
        // A dialog dismissed, or one GTK could not show, chooses nothing.
        if let Ok(chosen) = dialog
            .choose_font_future(window.as_ref(), initial.as_ref())
            .await
        {
            // A key the backend refuses is left as it was.
            let _ = settings.set_string(keys::CUSTOM_FONT, &chosen.to_str());
        }
    }
}
