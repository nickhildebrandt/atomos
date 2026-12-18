// SPDX-License-Identifier: GPL-3.0-or-later

//! One row of the list or of the sidebar: a file or a folder of the
//! archive, with what its columns show (File Roller 44.8's `FrFileData` as
//! `src/fr-window.c` puts it into its `GtkListStore`).

mod imp;

use adw::subclass::prelude::*;
use atomos_archive_manager_model::path::EntryPath;
use glib::prelude::*;

use crate::clock;
use crate::messages::{self, translated};

glib::wrapper! {
    /// A file or a folder of the archive, as a row shows it.
    pub struct Item(ObjectSubclass<imp::Item>);
}

impl Item {
    /// The row of `path`: a folder, or a file of `size` changed at `time`.
    #[must_use]
    pub fn new(path: &EntryPath, folder: bool, size: u64, time: Option<i64>) -> Self {
        let name = path.file_name();
        let location = format!("/{}", path.parent());
        let (kind, icon) = if folder {
            (
                translated(messages::FOLDER),
                gio::ThemedIcon::new("folder").upcast(),
            )
        } else {
            let (guessed, _) = gio::content_type_guess(Some(name.as_str()), None);
            (
                gio::content_type_get_description(&guessed).to_string(),
                gio::content_type_get_icon(&guessed),
            )
        };
        let item: Self = glib::Object::builder()
            .property("name", &name)
            .property("size", size)
            .property("size-text", glib::format_size(size).to_string())
            .property("kind", kind)
            .property("time", time.unwrap_or(0))
            .property("modified", time.map_or_default(clock::written))
            .property("location", location)
            .property("folder", folder)
            .property("icon", icon)
            .build();
        item.imp().path.replace(path.clone());
        item
    }

    /// Its path in the archive.
    #[must_use]
    pub fn path(&self) -> EntryPath {
        self.imp().path.borrow().clone()
    }
}
