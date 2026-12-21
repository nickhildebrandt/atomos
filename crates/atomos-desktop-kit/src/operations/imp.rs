// SPDX-License-Identifier: Apache-2.0

//! The operations' subclass.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::Operation;
use crate::application::Application;
use crate::inhibit::Inhibitor;

/// The operations' subclass: every operation that runs, the ones the
/// indicator shows, and what the application is held and inhibited by
/// while they run.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Operations)]
pub struct Operations {
    /// The application whose work it is; weak, as the application holds
    /// its operations.
    pub(super) application: glib::WeakRef<Application>,
    /// The translation domain of the program the application is made of,
    /// in which the indicator's words are said.
    pub(super) domain: Cell<&'static str>,
    /// The program's name, untranslated: the title of its notification.
    pub(super) name: Cell<&'static str>,
    /// The identifier of the program, its desktop file's name.
    pub(super) identifier: Cell<&'static str>,
    /// Every operation that runs, shown or not yet, in the order started.
    pub(super) running: RefCell<Vec<Operation>>,
    /// The operations the indicator shows: those that have run for a
    /// second, and those that ended a moment ago.
    #[property(get, name = "model", type = gio::ListModel)]
    pub(super) shown: gio::ListStore,
    /// How many operations run.
    #[property(get)]
    pub(super) count: Cell<u32>,
    /// How far the shown operations that run and know it are, together:
    /// their fractions weighted by their sizes.
    #[property(get)]
    pub(super) fraction: Cell<f64>,
    /// Whether any shown operation that runs knows how far it is.
    #[property(get)]
    pub(super) determinate: Cell<bool>,
    /// Whether the indicator shows anything.
    #[property(get)]
    pub(super) active: Cell<bool>,
    /// The application held while work runs, so that it outlives its last
    /// window.
    pub(super) hold: RefCell<Option<gio::ApplicationHoldGuard>>,
    /// The session's end and the machine's sleep held off while work that
    /// writes runs, once some of it has been shown.
    pub(super) inhibitor: RefCell<Option<Inhibitor>>,
    /// The progress the dock was last told, in percent: none where it
    /// shows none.
    pub(super) launched: Cell<Option<u8>>,
    /// The question a closing window asks while work that writes runs,
    /// while it is asked.
    pub(super) asking: RefCell<Option<super::closing::Asking>>,
    /// The windows the question let close: their next close request is
    /// not asked again.
    pub(super) permitted: RefCell<Vec<glib::WeakRef<gtk::Window>>>,
    /// The operations that ended while no window of the application was
    /// shown, which its one notification tells of.
    pub(super) unseen: RefCell<Vec<Operation>>,
}

impl Default for Operations {
    fn default() -> Self {
        Self {
            application: glib::WeakRef::new(),
            domain: Cell::new(""),
            name: Cell::new(""),
            identifier: Cell::new(""),
            running: RefCell::default(),
            shown: gio::ListStore::new::<Operation>(),
            count: Cell::default(),
            fraction: Cell::default(),
            determinate: Cell::default(),
            active: Cell::default(),
            hold: RefCell::default(),
            inhibitor: RefCell::default(),
            launched: Cell::default(),
            asking: RefCell::default(),
            permitted: RefCell::default(),
            unseen: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Operations {
    const NAME: &'static str = "AtomosKitOperations";
    type Type = super::Operations;
}

#[glib::derived_properties]
impl ObjectImpl for Operations {}
