// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's rules for the dark and the high contrast styles,
//! loaded while each style is on, as libadwaita loads an application's
//! `style-dark.css` and `style-hc.css` from its resources. GNOME Calculator
//! 51.1 wrote them as media queries, which GTK 4.18 does not read; the
//! program's main stylesheet is the kit's to load ([`crate::application::PROGRAM`]).

use adw::prelude::*;

/// The rules of the dark style.
const DARK: &str = include_str!("../data/style-dark.css");
/// The rules of the high contrast style.
const HIGH_CONTRAST: &str = include_str!("../data/style-hc.css");

/// Loads the rules of the styles on now, and follows the style manager:
/// each set of rules is on `display` while its style is.
pub(crate) fn follow(display: &gtk::gdk::Display) {
    let styles = adw::StyleManager::for_display(display);
    for (rules, active, property) in [
        (
            DARK,
            adw::StyleManager::is_dark as fn(&adw::StyleManager) -> bool,
            "dark",
        ),
        (
            HIGH_CONTRAST,
            adw::StyleManager::is_high_contrast,
            "high-contrast",
        ),
    ] {
        let provider = gtk::CssProvider::new();
        provider.load_from_string(rules);
        let shown = display.clone();
        let apply = move |styles: &adw::StyleManager| {
            if active(styles) {
                gtk::style_context_add_provider_for_display(
                    &shown,
                    &provider,
                    gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
                );
            } else {
                gtk::style_context_remove_provider_for_display(&shown, &provider);
            }
        };
        apply(&styles);
        styles.connect_notify_local(Some(property), move |styles, _| apply(styles));
    }
}
