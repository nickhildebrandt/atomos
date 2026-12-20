// SPDX-License-Identifier: Apache-2.0

//! An item of a sidebar's section: one row, in libadwaita 1.9's
//! `AdwSidebarItem` shape.

mod imp;

use glib::subclass::prelude::*;

use crate::sidebar::SidebarSection;

glib::wrapper! {
    /// An item within a [`SidebarSection`], `AdwSidebarItem`'s stand-in: a
    /// title, which every item has; an icon, recommended; a subtitle, used
    /// sparingly; a tooltip in Pango markup; a suffix widget at the row's
    /// end; and whether it is enabled and visible. A row follows every
    /// change of these at once.
    ///
    /// It is final, where libadwaita's may be subclassed: a Rust base
    /// class needs `unsafe` (the desktop's rulebook, R6.3), so an app keeps
    /// what belongs to an item beside it -- in the model a section is
    /// bound to -- rather than in a subclass.
    pub struct SidebarItem(ObjectSubclass<imp::SidebarItem>);
}

impl SidebarItem {
    /// A new item titled `title`.
    #[must_use]
    pub fn new(title: &str) -> Self {
        glib::Object::builder().property("title", title).build()
    }

    /// Its position among every item of its sidebar, as the sidebar's
    /// `items`, `selected` and `activated` count it; its position in its
    /// section where the section is in no sidebar, and 0 where it is in no
    /// section.
    #[must_use]
    pub fn index(&self) -> u32 {
        let before = self
            .section()
            .and_then(|section| {
                section
                    .sidebar()
                    .map(|sidebar| sidebar.items_before(&section))
            })
            .unwrap_or(0);
        before + self.section_index()
    }

    /// Its position in its section, 0 where it is in none.
    #[must_use]
    pub fn section_index(&self) -> u32 {
        self.imp().section_index.get()
    }

    /// Puts the item at `index` of `section`, or takes it out of every
    /// section with `None`: what its section does as its list changes,
    /// before the list says so.
    pub(super) fn placed(&self, section: Option<&SidebarSection>, index: u32) {
        let imp = self.imp();
        imp.section_index.set(index);
        if imp.section.upgrade().as_ref() != section {
            imp.section.set(section);
            self.notify_section();
        }
    }
}
