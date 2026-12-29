// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `data/org.gnome.FileRoller.gschema.xml`,
//! `src/preferences.c`; ported to Rust, five schemas made one, the keys nothing
//! reads left out and the window's size the compositor's.
//!
//! The Archive Manager's settings: the schema's identifier and keys, and the
//! enumerations its `<enum>`s declare, mirrored as GLib enumerations so that
//! a key's value is read by its nick
//! (`data/de.ts13.atomos.ArchiveManager.gschema.xml`, ported from File
//! Roller's five schemas in `data/org.gnome.FileRoller.gschema.xml`).
//!
//! A choice made in a dialog is written the moment the dialog is answered,
//! the View Options' -- the list's mode, the sort, hidden files -- the
//! moment they change; whether the window's sidebar shows and its name
//! column's width when the window closes, as upstream. The window's size
//! and whether it is maximised are the compositor's to keep, not the app's
//! (decision 0361). The sidebar's width is read alone: the split view is
//! not resized by hand, so it never changes.

use atomos_archive_manager_model::codec::Level;

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("ArchiveManager");

/// The keys of the schema.
pub mod keys {
    /// The column the list is sorted by, an enumeration.
    pub const SORT_METHOD: &str = "sort-method";
    /// Ascending or descending, an enumeration.
    pub const SORT_TYPE: &str = "sort-type";
    /// Every file, or the archive's folders, an enumeration.
    pub const LIST_MODE: &str = "list-mode";
    /// Whether the type column is shown, `b`.
    pub const SHOW_TYPE: &str = "show-type";
    /// Whether the size column is shown, `b`.
    pub const SHOW_SIZE: &str = "show-size";
    /// Whether the modification time column is shown, `b`.
    pub const SHOW_TIME: &str = "show-time";
    /// Whether the location column is shown, `b`.
    pub const SHOW_PATH: &str = "show-path";
    /// Whether files and folders whose names start with a dot are listed,
    /// `b`.
    pub const SHOW_HIDDEN: &str = "show-hidden";
    /// The name column's width, `i`.
    pub const NAME_COLUMN_WIDTH: &str = "name-column-width";
    /// The sidebar's width, `i`.
    pub const SIDEBAR_WIDTH: &str = "sidebar-width";
    /// Whether the sidebar is shown, `b`.
    pub const VIEW_SIDEBAR: &str = "view-sidebar";
    /// How hard new data is compressed, an enumeration.
    pub const COMPRESSION_LEVEL: &str = "compression-level";
    /// Whether an extraction leaves newer files, `b`.
    pub const SKIP_NEWER: &str = "skip-newer";
    /// Whether an extraction keeps the archive's folders, `b`.
    pub const RECREATE_FOLDERS: &str = "recreate-folders";
    /// The extension a new archive is offered with, `s`.
    pub const DEFAULT_EXTENSION: &str = "default-extension";
}

/// The column the list is sorted by (`SortMethod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosArchiveManagerSortMethod")]
pub enum SortMethod {
    /// By name.
    #[default]
    #[enum_value(nick = "name")]
    Name,
    /// By size.
    #[enum_value(nick = "size")]
    Size,
    /// By type.
    #[enum_value(nick = "type")]
    Type,
    /// By modification time.
    #[enum_value(nick = "time")]
    Time,
    /// By location.
    #[enum_value(nick = "path")]
    Path,
}

/// The direction of the sort (`SortType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosArchiveManagerSortType")]
pub enum SortType {
    /// Smallest first.
    #[default]
    #[enum_value(nick = "ascending")]
    Ascending,
    /// Largest first.
    #[enum_value(nick = "descending")]
    Descending,
}

/// What the list shows (`ListMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosArchiveManagerListMode")]
pub enum ListMode {
    /// Every file of the archive in one list.
    #[enum_value(nick = "all-files")]
    AllFiles,
    /// The archive's folders, one at a time.
    #[default]
    #[enum_value(nick = "as-folder")]
    AsFolder,
}

/// How hard new data is compressed (`CompressionLevel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosArchiveManagerCompressionLevel")]
pub enum CompressionLevel {
    /// The fastest.
    #[enum_value(nick = "very-fast")]
    VeryFast,
    /// Fast.
    #[enum_value(nick = "fast")]
    Fast,
    /// The formats' own default.
    #[default]
    #[enum_value(nick = "normal")]
    Normal,
    /// The smallest.
    #[enum_value(nick = "maximum")]
    Maximum,
}

impl CompressionLevel {
    /// The engine's level.
    #[must_use]
    pub const fn level(self) -> Level {
        match self {
            Self::VeryFast => Level::VeryFast,
            Self::Fast => Level::Fast,
            Self::Normal => Level::Normal,
            Self::Maximum => Level::Maximum,
        }
    }
}

/// The value of an enumeration key, read by its nick, which the program's
/// mirrored enumerations share with the schema; the enumeration's default
/// where the nick is not one of its own.
#[must_use]
pub fn enumerated<T>(settings: &gio::Settings, key: &str) -> T
where
    T: glib::prelude::StaticType + for<'a> glib::value::FromValue<'a> + Default + 'static,
{
    by_nick(&gio::prelude::SettingsExt::string(settings, key))
}

/// The value of an enumeration whose nick is `nick`; the default where it
/// has none of that nick.
#[must_use]
pub fn by_nick<T>(nick: &str) -> T
where
    T: glib::prelude::StaticType + for<'a> glib::value::FromValue<'a> + Default + 'static,
{
    glib::EnumClass::with_type(T::static_type())
        .and_then(|class| class.to_value_by_nick(nick))
        .and_then(|value| value.get::<T>().ok())
        .unwrap_or_default()
}

/// The nick of `value`, an enumeration's, as the schema writes it.
#[must_use]
pub fn nick_of<T>(value: T) -> String
where
    T: glib::prelude::StaticType + glib::value::ToValue + 'static,
{
    glib::EnumValue::from_value(&value.to_value())
        .map_or_default(|(_, value)| value.nick().to_owned())
}

/// Writes `value`, an enumeration's, to `key` by its nick.
pub fn set_enumerated<T>(settings: &gio::Settings, key: &str, value: T)
where
    T: glib::prelude::StaticType + glib::value::ToValue + 'static,
{
    // A key the schema has, with a nick of its enumeration: never refused.
    let _ = gio::prelude::SettingsExt::set_string(settings, key, &nick_of(value));
}
