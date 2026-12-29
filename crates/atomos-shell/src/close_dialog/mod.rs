// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/closeDialog.js`; ported to Rust and GTK 4, a component of its
//! own, Wait the default.
//!
//! The close dialog: gnome-shell's `CloseDialog` (`js/ui/closeDialog.js`)
//! -- "“%s” Is Not Responding", why, and Force Quit and
//! Wait -- shown over a window whose client has not answered the
//! compositor's ping. The compositor decides when it shows, where -- centred
//! over the window, directly above it -- and that it takes the keys the
//! window would have had; this window only shows the app's name and hands
//! the person's choice back (`wait_for_window`, `force_quit_window`).
//!
//! Wait is the default, which Return and Escape choose, where gnome-shell
//! makes Force Quit the default: a Return typed towards the frozen window
//! would end the app unasked (gnome-shell#5781), and an app is never ended
//! but by the person's deliberate choice.

mod imp;

use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::state::State;

glib::wrapper! {
    /// The close dialog's window.
    pub struct CloseDialog(ObjectSubclass<imp::CloseDialog>)
        @extends gtk::Window, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native,
            gtk::Root, gtk::ShortcutManager;
}

impl CloseDialog {
    /// The close dialog of `application`, showing `state`'s: shown while
    /// the compositor tells a window it is shown over.
    #[must_use]
    pub fn new(application: &impl IsA<gtk::Application>, state: &State) -> Self {
        let dialog: Self = glib::Object::builder()
            .property("application", application)
            .property("state", state)
            .build();
        // A call rather than a value (R4.5): the window is presented, with
        // Wait focused, when the dialog is shown, and hidden when it is not,
        // which no property of GtkWindow's binds.
        state.connect_close_dialog_shown_notify(glib::clone!(
            #[weak]
            dialog,
            move |state| dialog.shown(state.close_dialog_shown())
        ));
        dialog
    }

    /// Shows the dialog, Wait focused, where `shown`; hides it otherwise.
    fn shown(&self, shown: bool) {
        if shown {
            self.present();
            self.imp().wait.grab_focus();
        } else {
            self.set_visible(false);
        }
    }

    /// Wait, chosen.
    pub fn wait(&self) {
        self.imp().wait.emit_clicked();
    }

    /// Force Quit, chosen.
    pub fn force_quit(&self) {
        self.imp().force_quit.emit_clicked();
    }
}
