// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A face's selection (new in the port, decision 0267): whether the face
//! selects -- GNOME's selection mode, each row's check shown in place of
//! its delete button -- and how many of its items are selected, which the
//! window's header and action bar show.
//!
//! Each item holds whether it is selected (its `selected` property), so
//! that a selection outlives a row the list makes anew. The selection is
//! an object of its own, apart from its face, so that the rows the face's
//! list makes are joined to it without a reference back to the face: the
//! list holds the function that makes its rows, and the face the list.

mod imp;

use adw::prelude::*;
use glib::subclass::prelude::*;

use crate::overview;

glib::wrapper! {
    /// A face's selection.
    pub struct Selection(ObjectSubclass<imp::Selection>);
}

impl Default for Selection {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl Selection {
    /// Joins a row to the selection: the row's check shown and its delete
    /// button hidden while the face selects, the check holding whether the
    /// row's item is selected, and the count following the check -- so
    /// that whatever selects an item, its row, Select All or Undo, is
    /// counted once, by the row that shows it.
    pub fn join(
        &self,
        item: &impl IsA<glib::Object>,
        check: &gtk::CheckButton,
        delete: &gtk::Button,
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

    /// A row activated: its item's selection toggled while the face
    /// selects, and `open` done otherwise.
    pub fn activated(&self, item: &impl IsA<glib::Object>, open: impl FnOnce()) {
        if self.selecting() {
            item.set_property("selected", !item.property::<bool>("selected"));
        } else {
            open();
        }
    }

    /// Counts `store`'s items, and those of them that are selected, now and
    /// anew whenever the store changes; and unselects every one of them as a selection starts and
    /// as it ends, so that nothing stays selected from one to the next.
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
            move |_| overview::select_all(&store, false)
        ));
        self.recount();
    }

    /// Sets the number of the face's items, and of those selected, where
    /// they changed.
    fn recount(&self) {
        let (items, selected) = self.imp().store.upgrade().map_or((0, 0), |store| {
            (
                store.n_items(),
                overview::selected::<glib::Object>(&store).len(),
            )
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
