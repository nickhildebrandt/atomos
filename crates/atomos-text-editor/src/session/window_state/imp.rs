// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The window state's subclass.

use std::cell::{Cell, OnceCell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::document::Document;

/// The window state's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::WindowState)]
pub struct WindowState {
    /// The window's documents, in its order.
    #[property(get, construct_only)]
    documents: OnceCell<gio::ListModel>,
    /// The document the window shows.
    #[property(get, set, nullable, name = "visible-document")]
    visible_document: RefCell<Option<Document>>,
    /// Whether the window is the one in front.
    #[property(get, set)]
    active: Cell<bool>,
    /// The folder the window's folder pane shows.
    #[property(get, set, nullable)]
    folder: RefCell<Option<gio::File>>,
}

#[glib::object_subclass]
impl ObjectSubclass for WindowState {
    const NAME: &'static str = "AtomosTextEditorWindowState";
    type Type = super::WindowState;
}

#[glib::derived_properties]
impl ObjectImpl for WindowState {}
