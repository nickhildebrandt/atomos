// SPDX-License-Identifier: Apache-2.0

//! The operation's subclass.

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::{Scope, State};

/// The operation's subclass: what it does, how far it is, how it ended.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Operation)]
pub struct Operation {
    /// What the work is, for the person: `Extracting “photos.zip”`.
    #[property(get, set, construct_only)]
    pub(super) title: OnceCell<String>,
    /// What it is to the window it serves: a look for its view, or a
    /// change written.
    #[property(get, set, construct_only, builder(Scope::View))]
    pub(super) scope: Cell<Scope>,
    /// How many bytes it does in all, where it says: what it weighs in
    /// the progress of all the work together. Zero where it has not said.
    #[property(get)]
    pub(super) size: Cell<u64>,
    /// The line under it: how far it is while it runs, its result once it
    /// has ended.
    #[property(get)]
    pub(super) status: RefCell<String>,
    /// How much of it is done, from 0 to 1, where it knows.
    #[property(get, minimum = 0.0, maximum = 1.0)]
    pub(super) fraction: Cell<f64>,
    /// Whether it knows how much is done: a fraction has been said.
    #[property(get)]
    pub(super) determinate: Cell<bool>,
    /// Whether it runs, or how it ended.
    #[property(get, builder(State::Running))]
    pub(super) state: Cell<State>,
    /// Whether it runs: what the view shows its progress and its Cancel
    /// by, derived from its state.
    #[property(name = "running", get = Self::is_running, type = bool)]
    _running: (),
    /// The symbolic icon of how it ended, none while it runs: derived from
    /// its state.
    #[property(name = "icon-name", get = Self::icon, type = String)]
    _icon_name: (),
    /// What the work watches to stop when the person cancels it.
    #[property(get)]
    pub(super) cancellable: gio::Cancellable,
}

#[glib::object_subclass]
impl ObjectSubclass for Operation {
    const NAME: &'static str = "AtomosKitOperation";
    type Type = super::Operation;
}

#[glib::derived_properties]
impl ObjectImpl for Operation {}

impl Operation {
    /// Whether it runs.
    fn is_running(&self) -> bool {
        self.state.get() == State::Running
    }

    /// The icon of how it ended.
    fn icon(&self) -> String {
        self.state.get().icon_name().to_owned()
    }
}
