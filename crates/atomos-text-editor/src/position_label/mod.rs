// SPDX-License-Identifier: GPL-3.0-or-later

//! The position label: the cursor's line and column, shown over the text a
//! moment after the cursor jumps, then faded out (GNOME Text Editor 51.0's
//! `EditorPositionLabel`, `src/editor-position-label.c`, and its fade,
//! `_editor_widget_hide_with_fade_delay` in `src/editor-utils.c`).
//!
//! The fade is libadwaita's timed animation of the label's opacity, which
//! follows the desktop's choice to reduce animation; the label is shown
//! again at once where the cursor jumps while it fades.

mod imp;

use std::time::Duration;

use adw::prelude::*;
use gtk::subclass::prelude::*;

/// How long the position stays before it fades: upstream's
/// `HIDE_POSITION_DELAY_SECONDS`.
pub const SHOWN: Duration = Duration::from_secs(1);

/// How long the fade lasts, in milliseconds: upstream's.
pub const FADE_MILLISECONDS: u32 = 500;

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
        if let Some(fade) = imp.fade.borrow().as_ref() {
            fade.reset();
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

    /// Fades the label out, and hides it when the fade ends.
    fn fade(&self) {
        let imp = self.imp();
        let mut fade = imp.fade.borrow_mut();
        let animation = fade.get_or_insert_with(|| {
            let target = adw::PropertyAnimationTarget::new(self, "opacity");
            let animation = adw::TimedAnimation::new(self, 1.0, 0.0, FADE_MILLISECONDS, target);
            animation.set_easing(adw::Easing::EaseOutCubic);
            animation.connect_done(glib::clone!(
                #[weak(rename_to = label)]
                self,
                move |_| {
                    label.set_visible(false);
                    label.set_opacity(1.0);
                }
            ));
            animation
        });
        animation.play();
    }
}
