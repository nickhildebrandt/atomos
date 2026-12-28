// SPDX-License-Identifier: GPL-3.0-or-later

//! The one shape of the four lists -- world clocks, alarms, stopwatches and
//! timers -- and what every one of them does alike (new in the port,
//! decision 0267): a row shows its item's title, its time and a line under
//! it, then its controls, then a small round delete button, all in the
//! same places; a list with no item is the kit's empty state; a face
//! selects several items at once, GNOME's selection mode, and deletes them
//! together; and whatever is deleted comes back by the toast's Undo, as a
//! stopwatch reset does with its laps (Escape never destroys, R23.9).
//!
//! Each face's selection is a [`Selection`](crate::selection::Selection)
//! of its own; what is selected, taken out and put back is found here, by
//! the items' `selected` property, the four kinds alike.

use adw::prelude::*;
use atomos_clocks_model::text::Text;
use atomos_desktop_kit::label::{self, Label};
use atomos_gettext::Message;

use crate::messages;

/// The items of `store` that are selected, in the store's order.
#[must_use]
pub fn selected<T: IsA<glib::Object>>(store: &gio::ListStore) -> Vec<T> {
    store
        .iter::<T>()
        .flatten()
        .filter(|item| item.property::<bool>("selected"))
        .collect()
}

/// Selects every item of `store`, or none.
pub fn select_all(store: &gio::ListStore, selected: bool) {
    for item in store.iter::<glib::Object>().flatten() {
        item.set_property("selected", selected);
    }
}

/// Takes `items` out of `store`: each with the position it had, the first
/// first, so that [`put_back`] brings them back where they were.
pub fn take_out<T: IsA<glib::Object>>(store: &gio::ListStore, items: &[T]) -> Vec<(u32, T)> {
    let mut taken: Vec<(u32, T)> = items
        .iter()
        .filter_map(|item| store.find(item).map(|position| (position, item.clone())))
        .collect();
    taken.sort_by_key(|(position, _)| *position);
    for (position, _) in taken.iter().rev() {
        store.remove(*position);
    }
    taken
}

/// Puts what [`take_out`] took back where it was, unselected.
pub fn put_back<T: IsA<glib::Object>>(store: &gio::ListStore, taken: &[(u32, T)]) {
    for (position, item) in taken {
        item.set_property("selected", false);
        store.insert((*position).min(store.n_items()), item);
    }
}

/// Says in a toast of the window's that `count` things were deleted, the
/// message its plural, with Undo, which calls `undo`; `gone` is called
/// once the toast went without Undo. The toast; none where `widget` is in
/// no window's toast overlay, where `gone` is called at once.
pub fn offer_undo(
    widget: &impl IsA<gtk::Widget>,
    message: Message,
    count: usize,
    undo: impl Fn() + 'static,
    gone: impl Fn() + 'static,
) -> Option<adw::Toast> {
    offer_undo_titled(widget, &counted(message, count), messages::UNDO, undo, gone)
}

/// Says `title` in a toast of the window's, with `button` -- Undo, or
/// Undo with the act it undoes -- which calls `undo`; `gone` is called
/// once the toast went without it. The toast; none where `widget` is in no
/// window's toast overlay, where `gone` is called at once.
pub fn offer_undo_titled(
    widget: &impl IsA<gtk::Widget>,
    title: &str,
    button: Label,
    undo: impl Fn() + 'static,
    gone: impl Fn() + 'static,
) -> Option<adw::Toast> {
    let Some(overlay) = widget
        .ancestor(adw::ToastOverlay::static_type())
        .and_downcast::<adw::ToastOverlay>()
    else {
        gone();
        return None;
    };
    let toast = adw::Toast::builder().title(title).build();
    label::set_toast_button(&toast, button, messages::translated);
    let undone = std::rc::Rc::new(std::cell::Cell::new(false));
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
