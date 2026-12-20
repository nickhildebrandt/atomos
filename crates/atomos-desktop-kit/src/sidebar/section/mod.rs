// SPDX-License-Identifier: Apache-2.0

//! A section of a sidebar, in libadwaita 1.9's `AdwSidebarSection` shape.

mod imp;

use std::rc::Rc;

use gio::prelude::*;
use glib::subclass::prelude::*;

use crate::sidebar::{Sidebar, SidebarItem, insertion};

glib::wrapper! {
    /// A section within a [`Sidebar`], `AdwSidebarSection`'s stand-in: its
    /// items under an optional title. A section without a title is set off
    /// from the one before it by a separator, or by space in page mode.
    ///
    /// Its items are added and removed by hand, or follow a model through
    /// [`bind_model`](Self::bind_model); while a model is bound, the
    /// section is the model's, and adding or removing an item by hand
    /// changes nothing, as libadwaita refuses it. An item is in one section
    /// at a time: one already in a section is not added to another.
    pub struct SidebarSection(ObjectSubclass<imp::SidebarSection>);
}

impl Default for SidebarSection {
    fn default() -> Self {
        Self::new()
    }
}

impl SidebarSection {
    /// A new section, without a title or items.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Adds `item` after the section's last.
    pub fn append(&self, item: &SidebarItem) {
        self.insert(item, -1);
    }

    /// Adds `item` before the section's first.
    pub fn prepend(&self, item: &SidebarItem) {
        self.insert(item, 0);
    }

    /// Adds `item` at `position`; after the last where `position` is
    /// negative or past the end.
    pub fn insert(&self, item: &SidebarItem, position: i32) {
        if self.is_bound() || item.section().is_some() {
            return;
        }
        let position = insertion(position, self.imp().items.n_items());
        self.spliced(position, 0, std::slice::from_ref(item));
    }

    /// Takes `item` out of the section.
    pub fn remove(&self, item: &SidebarItem) {
        if self.is_bound() || item.section().as_ref() != Some(self) {
            return;
        }
        self.spliced(item.section_index(), 1, &[]);
    }

    /// Takes every item out of the section.
    pub fn remove_all(&self) {
        if !self.is_bound() {
            self.cleared();
        }
    }

    /// The item at `index` of the section, if there is one.
    #[must_use]
    pub fn item(&self, index: u32) -> Option<SidebarItem> {
        self.imp().items.item(index).and_downcast()
    }

    /// Makes the section's items follow `model`, one made of each of its
    /// objects by `create_item`, as `AdwSidebarSection`'s `bind_model` and
    /// `GtkListBox`'s do; `None` unbinds the model and leaves the section
    /// empty. The items there were before are taken out.
    pub fn bind_model<F>(&self, model: Option<&impl IsA<gio::ListModel>>, create_item: F)
    where
        F: Fn(&glib::Object) -> SidebarItem + 'static,
    {
        if let Some((bound, handler)) = self.imp().bound.take() {
            bound.disconnect(handler);
        }
        self.cleared();
        let Some(model) = model.map(|model| model.as_ref().clone()) else {
            return;
        };
        let create_item = Rc::new(create_item);
        let handler = model.connect_items_changed(glib::clone!(
            #[weak(rename_to = section)]
            self,
            #[strong]
            create_item,
            move |model, position, removed, added| {
                section.spliced(
                    position,
                    removed,
                    &made(model, position, added, &*create_item),
                );
            }
        ));
        self.spliced(0, 0, &made(&model, 0, model.n_items(), &*create_item));
        self.imp().bound.replace(Some((model, handler)));
    }

    /// Whether a model is bound, which owns the section's items.
    fn is_bound(&self) -> bool {
        self.imp().bound.borrow().is_some()
    }

    /// Takes every item out, bound or not.
    fn cleared(&self) {
        self.spliced(0, self.imp().items.n_items(), &[]);
    }

    /// Replaces `removed` items at `position` with `added`: each item told
    /// where it is now -- the ones taken out, the ones put in and the ones
    /// after them -- before the list says it changed, so that whoever the
    /// list tells finds every index right.
    fn spliced(&self, position: u32, removed: u32, added: &[SidebarItem]) {
        let items = &self.imp().items;
        let gone: Vec<SidebarItem> = (position..position + removed)
            .filter_map(|index| items.item(index).and_downcast())
            .collect();
        for item in &gone {
            item.placed(None, 0);
        }
        let later: Vec<SidebarItem> = (position + removed..items.n_items())
            .filter_map(|index| items.item(index).and_downcast())
            .collect();
        for (item, index) in added.iter().chain(&later).zip(position..) {
            item.placed(Some(self), index);
        }
        items.splice(position, removed, added);
    }

    /// Joins the section to `sidebar`, or takes it out of every sidebar with
    /// `None`.
    pub(super) fn joined(&self, sidebar: Option<&Sidebar>) {
        self.imp().sidebar.set(sidebar);
        self.notify_sidebar();
    }
}

/// The items `create_item` makes of `added` objects of `model` from
/// `position`.
fn made<F>(model: &gio::ListModel, position: u32, added: u32, create_item: &F) -> Vec<SidebarItem>
where
    F: Fn(&glib::Object) -> SidebarItem,
{
    (position..position + added)
        .filter_map(|index| model.item(index))
        .map(|object| create_item(&object))
        .collect()
}
