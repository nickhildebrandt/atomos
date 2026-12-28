// SPDX-License-Identifier: GPL-3.0-or-later

//! One item of a view: a file or a folder, with what the grid's cell and
//! the list's columns show of it (GNOME Files 52.alpha's `NautilusViewItem`,
//! `src/nautilus-view-item.c`, and what `src/nautilus-file.c` says of a
//! file).

mod imp;

use std::path::{Path, PathBuf};

use adw::subclass::prelude::*;
use atomos_files_model::listing::{Entry, Kind};
use atomos_matching::file_collation_key;
use atomos_system_clock::SystemClock;

use crate::format;

glib::wrapper! {
    /// A file or a folder, as a view shows it.
    pub struct Item(ObjectSubclass<imp::Item>);
}

impl Item {
    /// The item of the file at `path`, whose entry is `entry` and whose
    /// content type is `content_type`; `location` is what a view of files
    /// of many folders says of where it is, empty in a folder's view; its
    /// modification dated by `clock`.
    #[must_use]
    pub fn new(
        path: &Path,
        entry: &Entry,
        content_type: &str,
        location: &str,
        clock: &SystemClock,
    ) -> Self {
        let folder = matches!(entry.kind, Kind::Folder | Kind::Link { to_folder: true });
        let modified = entry.modified.unwrap_or(i64::MIN);
        let item: Self = glib::Object::builder()
            .property("name", &entry.display_name)
            .property("icon", gio::content_type_get_icon(content_type))
            .property("size", entry.size)
            .property(
                "size-text",
                if folder {
                    String::new()
                } else {
                    glib::format_size(entry.size).to_string()
                },
            )
            .property("modified", modified)
            .property(
                "modified-text",
                entry
                    .modified
                    .map_or_else(String::new, |modified| format::date(modified, clock)),
            )
            .property("content-type", content_type)
            .property(
                "kind",
                gio::content_type_get_description(content_type).to_string(),
            )
            .property("location", location)
            .property("folder", folder)
            .property("hidden", entry.hidden)
            .build();
        let details: Vec<String> = [item.location(), item.size_text(), item.modified_text()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect();
        item.set_details(details.join(" \u{b7} "));
        item.imp().path.replace(path.to_path_buf());
        item
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.imp().path.borrow().clone()
    }

    /// Its name's key in the one order of names of a list of files, whose
    /// bytes the view sorts by: made once, at the first sort, and kept, as
    /// the name is.
    #[must_use]
    pub fn name_key(&self) -> &str {
        self.imp()
            .name_key
            .get_or_init(|| file_collation_key(&self.name()))
    }
}
