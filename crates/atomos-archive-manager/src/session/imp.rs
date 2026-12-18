// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's subclass.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::Arc;

use adw::subclass::prelude::*;
use atomos_archive_manager_model::control::Control;
use atomos_archive_manager_model::format::Format;
use atomos_archive_manager_model::path::EntryPath;
use atomos_archive_manager_model::reading::Archive;
use glib::prelude::*;

/// The session's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Session)]
pub struct Session {
    /// The archive's file name, or nothing before one is opened.
    #[property(get)]
    pub(super) title: RefCell<String>,
    /// Whether an archive is open, or a new one waits for its files.
    #[property(get)]
    pub(super) loaded: Cell<bool>,
    /// Whether an operation runs.
    #[property(get)]
    pub(super) busy: Cell<bool>,
    /// How much of it is done, from 0 to 1.
    #[property(get)]
    pub(super) fraction: Cell<f64>,
    /// What it does, for the person.
    #[property(get)]
    pub(super) message: RefCell<String>,
    /// Whether the archive can be changed.
    #[property(get)]
    pub(super) modifiable: Cell<bool>,
    /// The folder shown, as the location bar writes it.
    #[property(get)]
    pub(super) location: RefCell<String>,
    /// Whether there is a folder to go back to.
    #[property(get)]
    pub(super) can_go_back: Cell<bool>,
    /// Whether there is one to go forward to.
    #[property(get)]
    pub(super) can_go_forward: Cell<bool>,
    /// Whether the folder shown has a parent.
    #[property(get)]
    pub(super) can_go_up: Cell<bool>,
    /// Whether every file is listed, rather than one folder.
    #[property(get, set = Self::set_all_files, explicit_notify)]
    pub(super) all_files: Cell<bool>,
    /// What the search looks for; nothing where it is closed.
    #[property(get, set = Self::set_query, explicit_notify)]
    pub(super) query: RefCell<String>,
    /// How many entries were left out for their names.
    #[property(get)]
    pub(super) refused: Cell<u32>,
    /// The archive.
    pub(super) archive: RefCell<Option<Arc<Archive>>>,
    /// A new archive's file and format, before its first files.
    pub(super) pending: RefCell<Option<(PathBuf, Format)>>,
    /// The folder shown.
    pub(super) folder: RefCell<EntryPath>,
    /// The folders gone back from, the latest last.
    pub(super) back: RefCell<Vec<EntryPath>>,
    /// The folders gone forward from.
    pub(super) forward: RefCell<Vec<EntryPath>>,
    /// The rows of the list.
    pub(super) items: gio::ListStore,
    /// The rows of the sidebar's top: the archive itself.
    pub(super) roots: gio::ListStore,
    /// Whether the window closed: no work starts any more.
    pub(super) closed: Cell<bool>,
    /// The controls of the operations running, the latest last: two may
    /// overlap, a member opened while other work runs.
    pub(super) controls: RefCell<Vec<Arc<Control>>>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            title: RefCell::default(),
            loaded: Cell::default(),
            busy: Cell::default(),
            fraction: Cell::default(),
            message: RefCell::default(),
            modifiable: Cell::default(),
            location: RefCell::new("/".to_owned()),
            can_go_back: Cell::default(),
            can_go_forward: Cell::default(),
            can_go_up: Cell::default(),
            all_files: Cell::default(),
            query: RefCell::default(),
            refused: Cell::default(),
            archive: RefCell::default(),
            pending: RefCell::default(),
            folder: RefCell::default(),
            back: RefCell::default(),
            forward: RefCell::default(),
            items: gio::ListStore::new::<crate::item::Item>(),
            roots: gio::ListStore::new::<crate::item::Item>(),
            closed: Cell::default(),
            controls: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Session {
    const NAME: &'static str = "AtomosArchiveManagerSession";
    type Type = super::Session;
}

#[glib::derived_properties]
impl ObjectImpl for Session {}

impl Session {
    /// Lists every file, or one folder again.
    fn set_all_files(&self, all: bool) {
        if self.all_files.replace(all) != all {
            self.obj().notify_all_files();
            self.obj().shown();
        }
    }

    /// Searches, or ends the search.
    fn set_query(&self, query: String) {
        if *self.query.borrow() != query {
            self.query.replace(query);
            self.obj().notify_query();
            self.obj().shown();
        }
    }
}
