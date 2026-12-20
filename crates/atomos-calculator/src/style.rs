// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's rules for the high contrast style, loaded while the
//! style is on, as libadwaita loads an application's `style-hc.css` from
//! its resources. GNOME Calculator 51.1 wrote them as media queries, which
//! GTK 4.18 does not read; the program's main stylesheet is the kit's to
//! load ([`crate::application::PROGRAM`]). Its one rule for the dark style
//! was the history tape's, which the history pane replaced.

/// The rules of the high contrast style.
const HIGH_CONTRAST: &str = include_str!("../data/style-hc.css");

/// Loads the rules of the high contrast style where it is on, and follows
/// the style manager: the rules are on `display` while the style is.
pub(crate) fn follow(display: &gtk::gdk::Display) {
    let styles = adw::StyleManager::for_display(display);
    let provider = gtk::CssProvider::new();
    provider.load_from_string(HIGH_CONTRAST);
    let shown = display.clone();
    let apply = move |styles: &adw::StyleManager| {
        if styles.is_high_contrast() {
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
    styles.connect_high_contrast_notify(apply);
}
