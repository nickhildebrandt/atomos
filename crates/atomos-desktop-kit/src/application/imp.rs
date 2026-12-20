// SPDX-License-Identifier: Apache-2.0

//! The application's subclass.

use std::cell::OnceCell;

use adw::subclass::prelude::*;

use crate::operations::Operations;
use crate::program::Program;

/// The application's subclass: what it was made of, set once as it is
/// made.
#[derive(Debug, Default)]
pub struct Application {
    /// The program.
    pub(super) program: OnceCell<&'static Program>,
    /// The work its windows show.
    pub(super) operations: OnceCell<Operations>,
}

#[glib::object_subclass]
impl ObjectSubclass for Application {
    const NAME: &'static str = "AtomosKitApplication";
    type Type = super::Application;
    type ParentType = adw::Application;
}

impl ObjectImpl for Application {}

impl ApplicationImpl for Application {}

impl GtkApplicationImpl for Application {}

impl AdwApplicationImpl for Application {}
