// SPDX-License-Identifier: GPL-3.0-or-later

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
    /// The window's width, as GTK keeps it for the window's next showing
    /// (its `default-width`); -1 where none was set.
    #[property(get, set)]
    width: Cell<i32>,
    /// The window's height, as its `default-height`; -1 where none was set.
    #[property(get, set)]
    height: Cell<i32>,
    /// Whether the window is maximised.
    #[property(get, set)]
    maximised: Cell<bool>,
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
