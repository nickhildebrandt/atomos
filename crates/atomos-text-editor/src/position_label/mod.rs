// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-position-label.c`, `src/editor-utils.c`; ported
//! to Rust, faded by the kit's fade out, which follows the desktop's choice to reduce
//! animation.
//!
//! The position label: the cursor's line and column, shown over the text a
//! moment after the cursor jumps, then faded out (GNOME Text Editor's
//! `EditorPositionLabel`, `src/editor-position-label.c`, and its fade,
//! `_editor_widget_hide_with_fade_delay` in `src/editor-utils.c`).
//!
//! The fade is the kit's fade out (the desktop's rulebook, R20.6), which
//! follows the desktop's choice to reduce animation; the label is shown
//! again at once where the cursor jumps while it fades.

mod imp;

use std::time::Duration;

use adw::prelude::*;
use gtk::subclass::prelude::*;

/// How long the position stays before it fades: upstream's
/// `HIDE_POSITION_DELAY_SECONDS`.
pub const SHOWN: Duration = Duration::from_secs(1);

glib::wrapper! {
    /// The position label.
    pub struct PositionLabel(ObjectSubclass<imp::PositionLabel>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl PositionLabel {
    /// Writes the position, its line and column counted from one, without
    /// showing it.
    pub fn set_position(&self, line: u32, column: u32) {
        let imp = self.imp();
        imp.line.set_label(&format!("{line}, "));
        imp.column.set_label(&column.to_string());
    }

    /// Shows the position for a moment, then fades it out.
    pub fn show(&self, line: u32, column: u32) {
        self.set_position(line, column);
        let imp = self.imp();
        if let Some(fade) = imp.fade.get() {
            fade.stop();
        }
        if let Some(source) = imp.hide_source.take() {
            source.remove();
        }
        self.set_opacity(1.0);
        self.set_visible(true);
        let source = glib::timeout_add_local_once(
            SHOWN,
            glib::clone!(
                #[weak(rename_to = label)]
                self,
                move || {
                    label.imp().hide_source.replace(None);
                    label.fade();
                }
            ),
        );
        imp.hide_source.replace(Some(source));
    }

    /// Fades the label out by the kit's fade (R20.6), and hides it when the
    /// fade ends.
    fn fade(&self) {
        self.imp()
            .fade
            .get_or_init(|| {
                let fade = atomos_desktop_kit::motion::FadeOut::new(self);
                fade.connect_done(glib::clone!(
                    #[weak(rename_to = label)]
                    self,
                    move || {
                        label.set_visible(false);
                        label.set_opacity(1.0);
                    }
                ));
                fade
            })
            .play();
    }
}
