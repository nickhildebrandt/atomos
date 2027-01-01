// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/disks.c`, `data/disks.ui`; ported to Rust, the columns
//! made in code and which file systems are listed the model's.
//!
//! The File Systems page (upstream's `src/disks.c` and `data/disks.ui`):
//! the file systems mounted, sorted by any column, by directory at first.
//!
//! The list is a `gio::ListStore` of [`FileSystem`] items under a
//! `gtk::SortListModel` whose sorter is the column view's; each column
//! sorts by its item's property, a string's in the desktop's one order of
//! names (`atomos_desktop_kit::order::names`, decision 0205) where
//! upstream's collates by the language, and a size's by
//! `gtk::NumericSorter`, as upstream's does (the rulebook, R4.3).
//! Which file systems are listed is the model's to decide
//! ([`atomos_system_monitor_model::reader::Mounted`]). Which columns
//! are shown, their order, widths and the sort are kept by [`Kept`].

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_monitor_model::file_systems::FileSystem as Value;

use crate::columns::Kept;
use crate::file_system::FileSystem;

/// The prefix of the column chooser's actions, inserted on the window.
pub const ACTIONS: &str = "file-systems";

glib::wrapper! {
    /// The File Systems page.
    pub struct FileSystemsPage(ObjectSubclass<imp::FileSystemsPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl FileSystemsPage {
    /// Makes the list and its columns' sorters; their cells are the
    /// template's.
    fn build(&self) {
        let imp = self.imp();
        let sorted = gtk::SortListModel::new(Some(imp.store.clone()), imp.column_view.sorter());
        imp.column_view
            .set_model(Some(&gtk::NoSelection::new(Some(sorted))));
        let columns = [
            (&imp.device_column, "device", false),
            (&imp.directory_column, "directory", false),
            (&imp.type_column, "kind", false),
            (&imp.total_column, "total", true),
            (&imp.free_column, "free", true),
            (&imp.available_column, "available", true),
            (&imp.used_column, "used", true),
        ];
        for (column, property, numeric) in columns {
            let expression = gtk::PropertyExpression::new(
                FileSystem::static_type(),
                gtk::Expression::NONE,
                property,
            );
            let order: gtk::Sorter = if numeric {
                gtk::NumericSorter::new(Some(expression)).upcast()
            } else {
                atomos_desktop_kit::order::names(expression)
            };
            column.set_sorter(Some(&order));
        }
    }

    /// Keeps the columns in `settings`, the file systems' child schema;
    /// the window inserts the chooser's actions under [`ACTIONS`].
    #[must_use]
    pub fn keep(&self, settings: gio::Settings) -> Kept {
        let imp = self.imp();
        let columns = vec![
            ("device", imp.device_column.get()),
            ("directory", imp.directory_column.get()),
            ("type", imp.type_column.get()),
            ("total", imp.total_column.get()),
            ("free", imp.free_column.get()),
            ("available", imp.available_column.get()),
            ("used", imp.used_column.get()),
        ];
        Kept::new(&imp.column_view, settings, columns, &[], ACTIONS)
    }

    /// Lists `file_systems`, in place of those listed.
    pub fn show(&self, file_systems: &[Value]) {
        let store = &self.imp().store;
        let items: Vec<FileSystem> = file_systems.iter().map(FileSystem::new).collect();
        store.splice(0, store.n_items(), &items);
    }

    /// The file systems listed, in the order shown: for the tests.
    #[must_use]
    pub fn rows(&self) -> Vec<FileSystem> {
        self.imp()
            .column_view
            .model()
            .map_or_else(Vec::new, |model| {
                (0..model.n_items())
                    .filter_map(|position| model.item(position).and_downcast::<FileSystem>())
                    .collect()
            })
    }
}
