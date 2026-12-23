// SPDX-License-Identifier: Apache-2.0

//! A list's selection: GNOME's selection mode over a `GtkListBox` (decision
//! 0267) -- whether the list selects, each row's check shown in place of
//! its delete button, and how many of its items are selected, which the
//! window's header ("N Selected") and its action bar (Select All, Delete)
//! show -- and the items selected, taken out at once and put back where
//! they were by the Undo of [`toast::undoable`](crate::toast::undoable)'s
//! toast (the desktop's rulebook, R23.5: a destructive action that can be
//! undone is an Undo toast, not a confirmation).
//!
//! Each item holds whether it is selected, its boolean `selected` property,
//! so that a selection outlives a row the list makes anew. The selection is
//! an object of its own, apart from the view that holds the list, so that
//! the rows the list makes are joined to it without a reference back to the
//! view: the list holds the function that makes its rows, and the view the
//! list. A list, column or grid view of GTK's selects through the
//! `gtk::MultiSelection` it is made over instead, as Files and the Archive
//! Manager do (decision 0267's alternatives).
//!
//! The kit carries no word here either: the app says "N Selected", names
//! its buttons and counts what it deleted in its own translation domain.

mod imp;

use adw::prelude::*;
use glib::subclass::prelude::*;

glib::wrapper! {
    /// A list's selection.
    pub struct Selection(ObjectSubclass<imp::Selection>);
}

impl Default for Selection {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl Selection {
    /// Joins a row to the selection: the row's `check` shown and its
    /// `delete` button hidden while the list selects, the check holding
    /// whether the row's `item` is selected, and the count following the
    /// check -- so that whatever selects an item, its row, Select All or
    /// Undo, is counted once, by the row that shows it.
    pub fn join(
        &self,
        item: &impl IsA<glib::Object>,
        check: &gtk::CheckButton,
        delete: &impl IsA<gtk::Widget>,
    ) {
        self.bind_property("selecting", check, "visible")
            .sync_create()
            .build();
        self.bind_property("selecting", delete, "visible")
            .invert_boolean()
            .sync_create()
            .build();
        item.bind_property("selected", check, "active")
            .bidirectional()
            .sync_create()
            .build();
        check.connect_active_notify(glib::clone!(
            #[weak(rename_to = selection)]
            self,
            move |_| selection.recount()
        ));
    }

    /// A row activated: its `item`'s selection toggled while the list
    /// selects, and `open` done otherwise.
    pub fn activated(&self, item: &impl IsA<glib::Object>, open: impl FnOnce()) {
        if self.selecting() {
            item.set_property("selected", !item.property::<bool>("selected"));
        } else {
            open();
        }
    }

    /// Counts `store`'s items, and those of them that are selected, now and
    /// anew whenever the store changes; and unselects every one of them as
    /// a selection starts and as it ends, so that nothing stays selected
    /// from one to the next.
    pub fn follow(&self, store: &gio::ListStore) {
        self.imp().store.set(Some(store));
        store.connect_items_changed(glib::clone!(
            #[weak(rename_to = selection)]
            self,
            move |_, _, _, _| selection.recount()
        ));
        self.connect_selecting_notify(glib::clone!(
            #[weak]
            store,
            move |_| select_all(&store, false)
        ));
        self.recount();
    }

    /// Sets the number of the list's items, and of those selected, where
    /// they changed.
    fn recount(&self) {
        let (items, selected) = self.imp().store.upgrade().map_or((0, 0), |store| {
            (store.n_items(), selected::<glib::Object>(&store).len())
        });
        if self.imp().items.replace(items) != items {
            self.notify_items();
        }
        let count = u32::try_from(selected).unwrap_or(u32::MAX);
        if self.imp().count.replace(count) != count {
            self.notify_count();
        }
    }
}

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
/// first, so that [`put_back`] brings them back where they were; an item
/// the store does not hold is left out.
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

/// Puts what [`take_out`] took back where it was, unselected; at the end
/// where the store has become shorter since.
pub fn put_back<T: IsA<glib::Object>>(store: &gio::ListStore, taken: &[(u32, T)]) {
    for (position, item) in taken {
        item.set_property("selected", false);
        store.insert((*position).min(store.n_items()), item);
    }
}
