// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/panel.js`; ported to Rust and GTK 4, the dots' geometry the
//! engine's.
//!
//! The Activities button's workspace indicator: a dot per workspace, the
//! active one wider and whole, the others smaller and dimmed
//! (gnome-shell's `WorkspaceIndicators` and `WorkspaceDot`,
//! `js/ui/panel.js`). The engine says what a dot looks
//! like at an expansion ([`atomos_shell_model::workspaces`]); this widget
//! measures and draws them at the position the compositor tells, frame by
//! frame while the desktop moves between workspaces -- under the fingers
//! or on the desktop's one motion -- so that the wide dot grows as the
//! other shrinks with the desktop, as gnome-shell's dots follow its
//! workspaces' adjustment (`WorkspaceIndicators._updateExpansion`,
//! gnome-shell 51.0 `js/ui/panel.js:178-195`). It moves by no motion of
//! its own.

mod imp;

use gtk::prelude::*;

glib::wrapper! {
    /// The workspace indicator.
    pub struct WorkspaceDots(ObjectSubclass<imp::WorkspaceDots>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl WorkspaceDots {
    /// The dots' widths, in the order drawn, at their size now.
    #[must_use]
    pub fn widths(&self) -> Vec<f64> {
        imp::dots(self).iter().map(|dot| dot.width).collect()
    }

    /// The dots' height, the dot's size, in pixels: half the text's, as
    /// upstream's `$scalable_icon_size * 0.5`.
    #[must_use]
    pub fn dot_size(&self) -> f64 {
        let points = self
            .pango_context()
            .font_description()
            .map_or(11.0, |description| {
                f64::from(description.size()) / f64::from(gtk::pango::SCALE)
            });
        // Points at GTK's 96 dots an inch; 16 px of 1em at 12 pt, as
        // upstream's to_em(16px) is an em.
        (points * 96.0 / 72.0 * 0.5).round()
    }
}
