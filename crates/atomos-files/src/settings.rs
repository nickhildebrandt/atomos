// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `data/org.gnome.nautilus.gschema.xml`; the schema's keys
//! this slice reads ported to Rust, the window's size the compositor's.
//!
//! Files's settings: the schema's identifier and keys, and the enumerations
//! its `<enum>`s declare, mirrored as GLib enumerations so that a key's
//! value is read by its nick (`data/de.ts13.atomos.Files.gschema.xml`,
//! ported from GNOME Files's `data/org.gnome.nautilus.gschema.xml`).
//!
//! A View Option -- the view, the sort, hidden files -- is written the
//! moment it changes (the rulebook, R8.3), and so is whether the sidebar
//! shows. The window's size and whether it is maximised are the
//! compositor's to keep, not the app's (decision 0361).

use atomos_files_model::order::SortKey;
use gio::prelude::*;

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Files");

/// The keys of the schema.
pub mod keys {
    /// The view a folder opens in, an enumeration.
    pub const VIEW: &str = "default-folder-viewer";
    /// What the views sort by, an enumeration.
    pub const SORT: &str = "default-sort-order";
    /// Whether the sort is reversed, `b`.
    pub const REVERSED: &str = "default-sort-in-reverse-order";
    /// Whether hidden files are shown, `b`.
    pub const SHOW_HIDDEN: &str = "show-hidden";
    /// Whether images show thumbnails of themselves, `b`.
    pub const THUMBNAILS: &str = "show-image-thumbnails";
    /// The largest image thumbnailed, in megabytes, `t`.
    pub const THUMBNAIL_LIMIT: &str = "thumbnail-limit";
    /// Whether the sidebar shows, `b`.
    pub const SIDEBAR: &str = "start-with-sidebar";
}

/// How a folder's items are shown (`de.ts13.atomos.Files.View`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosFilesView")]
pub enum View {
    /// A list of rows with columns.
    #[enum_value(nick = "list-view")]
    List = 1,
    /// A grid of icons.
    #[default]
    #[enum_value(nick = "icon-view")]
    Grid = 2,
}

/// What the views sort by (`de.ts13.atomos.Files.SortColumn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosFilesSortColumn")]
pub enum SortColumn {
    /// By name.
    #[default]
    #[enum_value(nick = "name")]
    Name = 0,
    /// By size.
    #[enum_value(nick = "size")]
    Size = 1,
    /// By type.
    #[enum_value(nick = "type")]
    Type = 2,
    /// By modification time.
    #[enum_value(nick = "date_modified")]
    Modified = 3,
}

impl SortColumn {
    /// The model's key of the column.
    #[must_use]
    pub const fn key(self) -> SortKey {
        match self {
            Self::Name => SortKey::Name,
            Self::Size => SortKey::Size,
            Self::Type => SortKey::Type,
            Self::Modified => SortKey::Modified,
        }
    }
}

impl View {
    /// The view `settings` keep.
    #[must_use]
    pub fn of(settings: &gio::Settings) -> Self {
        match settings.enum_(keys::VIEW) {
            1 => Self::List,
            _ => Self::Grid,
        }
    }

    /// The view's nick, its action's state.
    #[must_use]
    pub const fn nick(self) -> &'static str {
        match self {
            Self::List => "list-view",
            Self::Grid => "icon-view",
        }
    }
}

impl SortColumn {
    /// The column `settings` keep.
    #[must_use]
    pub fn of(settings: &gio::Settings) -> Self {
        match settings.enum_(keys::SORT) {
            1 => Self::Size,
            2 => Self::Type,
            3 => Self::Modified,
            _ => Self::Name,
        }
    }

    /// The column of `nick`, as the sort action's target names it; none
    /// for a nick it does not have.
    #[must_use]
    pub fn by_nick(nick: &str) -> Option<Self> {
        match nick {
            "name" => Some(Self::Name),
            "size" => Some(Self::Size),
            "type" => Some(Self::Type),
            "date_modified" => Some(Self::Modified),
            _ => None,
        }
    }

    /// The column's nick.
    #[must_use]
    pub const fn nick(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Size => "size",
            Self::Type => "type",
            Self::Modified => "date_modified",
        }
    }
}

/// Writes `value` to the enumeration `key` of `settings`.
pub fn set_enumerated(settings: &gio::Settings, key: &str, value: i32) {
    // A key the schema has, with a value of its enumeration: GSettings
    // refuses neither.
    let _ = gio::prelude::SettingsExt::set_enum(settings, key, value);
}
