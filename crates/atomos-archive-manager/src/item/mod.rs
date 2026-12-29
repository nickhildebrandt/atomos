// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-window.c`; ported to Rust as a list model's
//! item in place of a `GtkListStore` row, shared by the list and the sidebar.
//!
//! One row of the list or of the sidebar: a file or a folder of the
//! archive, with what its columns show (File Roller's `FrFileData` as
//! `src/fr-window.c` puts it into its `GtkListStore`).

mod imp;

use adw::subclass::prelude::*;
use atomos_archive::name::Name;
use atomos_quantity_notation::{Items, NOT_KNOWN, Stored};
use glib::prelude::*;

use crate::clock;
use crate::messages::{self, translated};

/// Which of the list's columns show: those a narrow list writes under each
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field for each column the settings show or hide"
)]
pub struct Columns {
    /// The location, where files of many folders are listed.
    pub location: bool,
    /// The size.
    pub size: bool,
    /// The type.
    pub kind: bool,
    /// The modification time.
    pub time: bool,
}

/// What a row's size column holds (CONTRIBUTING §5d rule 55).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Size {
    /// A file's size in bytes; none where the archive names none, as a
    /// compressed single file's member.
    File(Option<u64>),
    /// A folder: how many members it holds directly, which the column
    /// shows and sorts by, as GNOME Files sorts folders by their counts.
    Folder(u64),
}

glib::wrapper! {
    /// A file or a folder of the archive, as a row shows it.
    pub struct Item(ObjectSubclass<imp::Item>);
}

impl Item {
    /// The row of `path`: a folder or a file, by `size`, changed at
    /// `time`.
    #[must_use]
    pub fn new(path: &Name, size: Size, time: Option<i64>) -> Self {
        let notation = atomos_desktop_kit::numbers::notation();
        let (folder, sorted, size_text) = match size {
            Size::File(Some(bytes)) => (false, bytes, Stored(bytes).written(&notation)),
            Size::File(None) => (false, 0, NOT_KNOWN.to_owned()),
            Size::Folder(members) => (true, members, Items(members).written(&notation)),
        };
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
            .property("size", sorted)
            .property("size-text", size_text)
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

    /// Writes the narrow list's line under its name: what the columns
    /// `shown` would show -- its folder where files of many folders are
    /// listed, its size, its type, its time -- what is unknown left out,
    /// the rest joined by a middle dot, as GNOME Files's narrow list joins
    /// them.
    pub fn describe(&self, shown: Columns) {
        let parts = [
            (shown.location, self.location()),
            (shown.size, self.size_text()),
            (shown.kind, self.kind()),
            (shown.time, self.modified()),
        ];
        let details: Vec<String> = parts
            .into_iter()
            .filter(|(shown, part)| *shown && !part.is_empty())
            .map(|(_, part)| part)
            .collect();
        self.set_details(details.join(" \u{b7} "));
    }

    /// Its path in the archive.
    #[must_use]
    pub fn path(&self) -> Name {
        self.imp().path.borrow().clone()
    }
}
