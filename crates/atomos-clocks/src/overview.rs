// SPDX-License-Identifier: GPL-3.0-or-later

//! The one shape of the four lists -- world clocks, alarms, stopwatches and
//! timers -- and what every one of them does alike (new in the port,
//! decision 0267): a row shows its item's title, its time and a line under
//! it, then its controls, then a small round delete button, all in the
//! same places; a list with no item is the kit's empty state; a face
//! selects several items at once, GNOME's selection mode, and deletes them
//! together; and whatever is deleted comes back by the toast's Undo.
//!
//! Each face's selection is a [`Selection`] of its own, the kit's; what is
//! selected, taken out and put back is the kit's to find too, by the items'
//! `selected` property, the four kinds alike, and the toast that offers
//! Undo is the kit's, in the Clocks' words.
//!
//! [`Selection`]: atomos_desktop_kit::selection::Selection

use adw::prelude::*;
use atomos_clocks_model::text::Text;
use atomos_desktop_kit::toast;
use atomos_gettext::Message;

use crate::messages;

/// Says in a toast of the window's that `count` things were deleted, the
/// message its plural, with Undo, which calls `undo`; `gone` is called
/// once the toast went without Undo: the kit's Undo toast in the Clocks'
/// words. The toast; none where `widget` is in no window with a toast
/// overlay, where `gone` is called at once.
pub fn offer_undo(
    widget: &impl IsA<gtk::Widget>,
    message: Message,
    count: usize,
    undo: impl Fn() + 'static,
    gone: impl Fn() + 'static,
) -> Option<adw::Toast> {
    toast::undoable(
        widget,
        &counted(message, count),
        messages::UNDO,
        messages::translated,
        undo,
        gone,
    )
}

/// A plural message whose one value is `count`, in the user's language.
#[must_use]
pub fn counted(message: Message, count: usize) -> String {
    let count = u64::try_from(count).unwrap_or(u64::MAX);
    messages::text(&Text::counted(
        message,
        count,
        vec![Text::Literal(count.to_string())],
    ))
}
