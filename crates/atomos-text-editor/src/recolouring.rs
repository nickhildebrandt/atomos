// SPDX-License-Identifier: GPL-3.0-or-later

//! The window recoloured after the chosen style scheme, while
//! `recolor-window` is on (GNOME Text Editor 51.0's `update_css`,
//! `src/editor-application.c`): one stylesheet on the display, written by
//! the model's [`atomos_text_editor_model::recolouring::css`] from the
//! scheme in the variant libadwaita draws, and emptied when it is off.

use atomos_text_editor_model::recolouring;
use gtk::prelude::*;

use crate::settings::keys;
use crate::style;

/// Puts the recolouring's stylesheet on `display` and keeps it after the
/// preferences and the drawn variant.
pub fn follow(settings: &gio::Settings, display: &gtk::gdk::Display) {
    let provider = gtk::CssProvider::new();
    gtk::style_context_add_provider_for_display(
        display,
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 1,
    );
    let update = glib::clone!(
        #[strong]
        settings,
        #[strong]
        provider,
        move || provider.load_from_string(&stylesheet(&settings).unwrap_or_default())
    );
    update();
    for key in [keys::RECOLOUR_WINDOW, keys::STYLE_SCHEME] {
        let update = update.clone();
        settings.connect_changed(Some(key), move |_, _| update());
    }
    style::connect_changed(update);
}

/// The recolouring for the preferences now: the chosen scheme in the drawn
/// variant, where recolouring is on and the scheme is not libadwaita's own.
#[must_use]
pub fn stylesheet(settings: &gio::Settings) -> Option<String> {
    if !settings.boolean(keys::RECOLOUR_WINDOW) {
        return None;
    }
    let scheme = style::scheme(&settings.string(keys::STYLE_SCHEME), style::dark())?;
    recolouring::css(&style::Scheme::new(&scheme))
}
