// SPDX-License-Identifier: Apache-2.0

//! A toast, shown where every window of the atomos Desktop shows them: the
//! toast overlay at the root of its content (the desktop's rulebook,
//! R13.2: a toast for a failed action a person took; R23.5: a destructive
//! action that can be undone is an Undo toast, not a confirmation).
//!
//! A toast's title is text, never markup: a message or a name it holds is
//! shown as it is, and an `&` in a translation does not end the toast. The
//! kit carries no word: the app gives the title and the Undo button's
//! label in its own translation domain (decision 0267's alternatives).

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_gettext::Message;

use crate::label::{self, Label};
use crate::widgets;

/// Shows `text`, as text, as a toast in `window`'s outermost toast overlay, and
/// whether it had one to show it in. `window` may be a part of a window
/// with a toast overlay of its own -- a page of a dialog, which says its
/// failures over itself, not behind the dialog --: the overlay is sought
/// at and below it.
pub fn show(window: &impl IsA<gtk::Widget>, text: &str) -> bool {
    widgets::find(window, |_: &adw::ToastOverlay| true)
        .map(|overlay| {
            overlay.add_toast(adw::Toast::builder().title(text).use_markup(false).build());
        })
        .is_some()
}

/// Shows `title`, as text, as a toast with an Undo button labelled
/// `undo_label` (the app's "_Undo"), translated by `translate` as
/// [`label::set_toast_button`] translates one, in the outermost toast
/// overlay of the window `widget` is in, for what was done at once and can
/// be undone while the toast shows -- items deleted, which its Undo brings
/// back: `undo` is
/// called once the button is clicked, and `gone` once the toast went
/// without it, its time out or dismissed; never both. The toast; none where
/// the window has no toast overlay, or `widget` is in no window, where
/// `gone` is called at once.
pub fn undoable(
    widget: &impl IsA<gtk::Widget>,
    title: &str,
    undo_label: Label,
    translate: impl FnOnce(Message) -> String,
    undo: impl Fn() + 'static,
    gone: impl Fn() + 'static,
) -> Option<adw::Toast> {
    let Some(overlay) = overlay(widget) else {
        gone();
        return None;
    };
    let toast = adw::Toast::builder().title(title).use_markup(false).build();
    label::set_toast_button(&toast, undo_label, translate);
    // The button's click dismisses the toast after it, which then calls
    // nothing more.
    let undone = Rc::new(Cell::new(false));
    toast.connect_button_clicked(glib::clone!(
        #[strong]
        undone,
        move |_| {
            undone.set(true);
            undo();
        }
    ));
    toast.connect_dismissed(move |_| {
        if !undone.get() {
            gone();
        }
    });
    overlay.add_toast(toast.clone());
    Some(toast)
}

/// The outermost toast overlay of the window `widget` is in, `widget`
/// itself where it is a window.
fn overlay(widget: &impl IsA<gtk::Widget>) -> Option<adw::ToastOverlay> {
    widget
        .root()
        .and_then(|root| widgets::find(&root, |_: &adw::ToastOverlay| true))
}
