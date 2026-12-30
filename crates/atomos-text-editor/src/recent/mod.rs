// SPDX-License-Identifier: GPL-3.0-or-later

//! A recent document, as the open popover lists it: a file used before, or
//! a draft that is open (GNOME Text Editor 51.0's `EditorSidebarItem`,
//! `src/editor-sidebar-item.c`, and the age it was shown with,
//! `_editor_date_time_format` in `src/editor-utils.c`).
//!
//! The item is a `ViewModel` (R4.2): the session makes one per document and
//! keeps them in its list, in its order; the item derives what a row shows
//! -- the directory written short, how long ago the document was used, the
//! key the row's remove button forgets -- and makes its title and directory
//! into the search's keywords once, which the model crate ranks
//! ([`atomos_text_editor_model::search`]).
//!
//! Upstream asked the file system for a file's time of change each time an
//! item was made and showed nothing of it: the row's age was hidden. Here
//! the session hands in when the document was last used, and the row shows
//! it, by the desktop's one scheme of ages (roadmap M22.352). Upstream's
//! words for an age counted any time under two days as "Yesterday", so a
//! document used this morning was "Yesterday" by noon; here the days are
//! the calendar's, in the machine's zone, and a document used earlier the
//! same day is its time of day. A path inside the document portal is
//! not translated to its host path: the program runs outside a sandbox and
//! is handed host paths, and upstream asked the portal synchronously on the
//! main thread for every such row.

mod imp;

use atomos_desktop_kit::calendar;
use atomos_text_editor_model::path;
use atomos_text_editor_model::search::Keywords;
use atomos_time_notation::age::Detail;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

glib::wrapper! {
    /// A recent document, an item of the session's list.
    pub struct Recent(ObjectSubclass<imp::Recent>);
}

impl Recent {
    /// The recent document of `file`, last used at `used` where known; its
    /// title is the file's name.
    #[must_use]
    pub fn new(file: &gio::File, used: Option<&glib::DateTime>) -> Self {
        let recent: Self = glib::Object::builder().property("file", file).build();
        recent.set_title(name_of(file));
        recent.set_used(used);
        recent
    }

    /// The open draft `draft_id`, titled `title`.
    #[must_use]
    pub fn draft(draft_id: &str, title: &str) -> Self {
        let recent: Self = glib::Object::new();
        recent.set_draft_id(Some(draft_id));
        recent.set_title(title);
        recent
    }

    /// The document's title and directory as the search matches them:
    /// made once, and again after the title changed.
    #[must_use]
    pub fn keywords(&self) -> Keywords {
        let imp = self.imp();
        if let Some(keywords) = imp.keywords.borrow().as_ref() {
            return keywords.clone();
        }
        let keywords = Keywords::new(&imp.title.borrow(), &imp.directory.borrow());
        imp.keywords.replace(Some(keywords.clone()));
        keywords
    }
}

/// The name of `file` as a person reads it: its base name in UTF-8, or its
/// URI where it has none.
fn name_of(file: &gio::File) -> String {
    file.basename().map_or_else(
        || file.uri().to_string(),
        |name| glib::filename_display_name(name).to_string(),
    )
}

/// The directory `file` is in, as the row shows it: a local one with the
/// home directory written as `~`, another one as its URI, nothing where the
/// file is a root.
fn directory_of(file: &gio::File) -> String {
    let Some(parent) = file.parent() else {
        return String::new();
    };
    match parent.path() {
        Some(directory) if parent.is_native() => path::collapse(
            &glib::filename_display_name(&directory),
            &glib::filename_display_name(glib::home_dir()),
        ),
        _ => parent.uri().to_string(),
    }
}

/// Where `file` is, whole: its path where it is local, else its URI.
fn location_of(file: &gio::File) -> String {
    match file.path() {
        Some(path) if file.is_native() => glib::filename_display_name(path).to_string(),
        _ => file.uri().to_string(),
    }
}

/// How long ago `used` was, in words, now; empty where it is not known.
fn age_text(used: Option<&glib::DateTime>) -> String {
    used.map_or_default(|used| {
        age_at(
            used.to_unix(),
            jiff::Timestamp::now(),
            &jiff::tz::TimeZone::system(),
        )
    })
}

/// How long before `now`, in `zone`, a document was last used, `used`
/// seconds after the epoch: the desktop's one scheme of ages
/// (`atomos_time_notation::age`, roadmap M22.352) -- today's by its time
/// of day, "Yesterday", the week's by its weekday, then its date --, where
/// upstream said "Just now", "An hour ago", the month's name and "About a
/// year ago" (`editor_sidebar_item`); empty for a moment that is no
/// instant.
#[must_use]
pub fn age_at(used: i64, now: jiff::Timestamp, zone: &jiff::tz::TimeZone) -> String {
    jiff::Timestamp::from_second(used).map_or_default(|then| {
        calendar::aged(
            then,
            now,
            zone,
            Detail::Day,
            calendar::TWELVE_HOURS_BY_DEFAULT,
        )
    })
}
