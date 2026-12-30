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
use atomos_quantity_notation::Stored;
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
        let item: Self = glib::Object::new();
        item.imp().path.replace(path.to_path_buf());
        item.reread(entry, content_type, location, clock);
        item
    }

    /// Tells the item what its file is now -- its entry, content type and
    /// location read again --, the item a view shows staying the one
    /// shown (`atomos_files_model::reread`); its thumbnail let go where its
    /// size, its time of change or its type is not what it was, to be made
    /// again; its modification dated by `clock`.
    pub fn reread(&self, entry: &Entry, content_type: &str, location: &str, clock: &SystemClock) {
        let folder = matches!(entry.kind, Kind::Folder | Kind::Link { to_folder: true });
        let modified = entry.modified.unwrap_or(i64::MIN);
        if (self.size(), self.modified(), self.content_type().as_str())
            != (entry.size, modified, content_type)
        {
            self.set_thumbnail(None::<gtk::gdk::Paintable>);
        }
        self.set_name(entry.display_name.as_str());
        self.set_icon(gio::content_type_get_icon(content_type));
        self.set_size(entry.size);
        self.set_size_text(if folder {
            String::new()
        } else {
            Stored(entry.size).written(&atomos_desktop_kit::numbers::notation())
        });
        self.set_modified(modified);
        self.set_modified_text(
            entry
                .modified
                .map_or_else(String::new, |modified| format::date(modified, clock)),
        );
        self.set_content_type(content_type);
        self.set_kind(gio::content_type_get_description(content_type).to_string());
        self.set_location(location);
        self.set_folder(folder);
        self.set_hidden(entry.hidden);
        let details: Vec<String> = [self.location(), self.size_text(), self.modified_text()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect();
        self.set_details(details.join(" \u{b7} "));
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
