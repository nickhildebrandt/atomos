// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-session.c`; ported to Rust as a gtk-rs subclass.
//!
//! The session's subclass (GNOME Text Editor's `EditorSession`,
//! `src/editor-session.c`).

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use atomos_text_editor_model::arguments::Target;
use atomos_text_editor_model::keeping::Keeping;
use atomos_text_editor_model::session::State;
use glib::prelude::*;
use glib::subclass::prelude::*;

use super::WindowState;
use crate::recent::Recent;

/// The session's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Session)]
pub struct Session {
    /// The preferences, the ones the program opened.
    #[property(get, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// Where the session file is kept.
    pub(super) directory: OnceCell<PathBuf>,
    /// Where the app's store of unsaved work keeps the drafts.
    pub(super) drafts: OnceCell<PathBuf>,
    /// The desktop's privacy settings, where their schema is installed.
    pub(super) privacy: OnceCell<Option<gio::Settings>>,
    /// The application held while the session writes.
    pub(super) application: glib::WeakRef<adw::Application>,
    /// What is kept between runs: the drafts and the history, and the
    /// windows as last written.
    pub(super) state: RefCell<State>,
    /// The open popover's list.
    pub(super) recents: gio::ListStore,
    /// The state of each open window, in the order they were opened, the
    /// handler that follows its documents and the one that follows its
    /// folder.
    pub(super) windows: RefCell<Vec<(WindowState, glib::SignalHandlerId, glib::SignalHandlerId)>>,
    /// Whether this process restores the session's windows at its start.
    #[property(get, set)]
    pub(super) restore_pages: Cell<bool>,
    /// Whether this process writes the session and its drafts.
    #[property(get, set)]
    pub(super) kept: Cell<bool>,
    /// Whether the open popover's "Clear History" has anything to clear.
    #[property(get)]
    pub(super) can_clear_history: Cell<bool>,
    /// Where the command line asked a file's cursor to be.
    pub(super) positions: RefCell<Vec<(gio::File, Target)>>,
    /// The files of the pages closed, the last closed last, for reopening.
    pub(super) closed: RefCell<Vec<gio::File>>,
    /// Whether the session was read and its windows restored.
    pub(super) started: Cell<bool>,
    /// The pending write of the session file.
    pub(super) write_timeout: RefCell<Option<glib::SourceId>>,
    /// The pending writes of drafts, by draft: each timer armed at the
    /// first edit no draft holds, and moved by no edit after it (R22.13).
    pub(super) draft_timeouts: RefCell<BTreeMap<String, Keeping<glib::SourceId>>>,
    /// Whether the program is quitting.
    pub(super) quitting: Cell<bool>,
    /// Whether the last window's closing wrote the session as ended, its
    /// drafts with it, before the window went.
    pub(super) closed_written: Cell<bool>,
    /// Whether a write of the session file runs.
    pub(super) writing: Cell<bool>,
    /// Whether the shutdown write was asked and no window opened since: no
    /// autosave is queued then.
    pub(super) ended: Cell<bool>,
    /// The drafts written that the session's list could not take, being
    /// full, by identifier: their pages do not close by quitting.
    pub(super) unlisted: RefCell<BTreeSet<String>>,
    /// Whether a session file that was refused could not be set aside: it
    /// is not written over while it stays in its place.
    pub(super) refused_in_place: Cell<bool>,
    /// What windows are being opened with, each by its opening's number
    /// ([`super::Opening`]), in the order they were taken.
    pub(super) openings: RefCell<Vec<(u64, super::Opened)>>,
    /// The number the next opening takes.
    pub(super) next_opening: Cell<u64>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            settings: OnceCell::new(),
            directory: OnceCell::new(),
            drafts: OnceCell::new(),
            privacy: OnceCell::new(),
            application: glib::WeakRef::new(),
            state: RefCell::new(State::default()),
            recents: gio::ListStore::new::<Recent>(),
            windows: RefCell::new(Vec::new()),
            restore_pages: Cell::new(false),
            kept: Cell::new(false),
            can_clear_history: Cell::new(false),
            positions: RefCell::new(Vec::new()),
            closed: RefCell::new(Vec::new()),
            started: Cell::new(false),
            write_timeout: RefCell::new(None),
            draft_timeouts: RefCell::new(BTreeMap::new()),
            quitting: Cell::new(false),
            closed_written: Cell::new(false),
            writing: Cell::new(false),
            ended: Cell::new(false),
            unlisted: RefCell::new(BTreeSet::new()),
            refused_in_place: Cell::new(false),
            openings: RefCell::new(Vec::new()),
            next_opening: Cell::new(0),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Session {
    const NAME: &'static str = "AtomosTextEditorSession";
    type Type = super::Session;
}

#[glib::derived_properties]
impl ObjectImpl for Session {}
