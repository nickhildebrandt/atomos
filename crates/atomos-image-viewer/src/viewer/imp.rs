// SPDX-License-Identifier: GPL-3.0-or-later

//! The viewer's subclass: the picture shown, its folder and its view, and
//! the properties the window binds.
//!
//! Every property is read-only from outside: the viewer derives them from
//! its picture and its view, and tells each where it changes.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::LazyLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_image_viewer_model::view::folder::Folder;
use atomos_image_viewer_model::view::viewport::Viewport;
use gtk::gdk;

use crate::decoding::Source;

/// The viewer's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Viewer)]
pub struct Viewer {
    /// The page the window shows: `empty`, `loading`, `shown` or
    /// `failed`.
    #[property(get)]
    pub(super) page: RefCell<String>,
    /// The window's title: the picture's file name, or the program's name
    /// while it shows none.
    #[property(get)]
    pub(super) title: RefCell<String>,
    /// The zoom level as its button says it: `34 %`.
    #[property(get)]
    pub(super) zoom_label: RefCell<String>,
    /// Why the picture is not shown, on the failed page.
    #[property(get)]
    pub(super) failure: RefCell<String>,
    /// The frame drawn: the screen's size, or the whole picture.
    #[property(get, nullable)]
    pub(super) texture: RefCell<Option<gdk::Texture>>,
    /// Whether the view can zoom in further.
    #[property(get)]
    pub(super) can_zoom_in: Cell<bool>,
    /// Whether it can zoom out: it is not at its best fit.
    #[property(get)]
    pub(super) can_zoom_out: Cell<bool>,
    /// Whether a picture of the folder comes before the one shown.
    #[property(get)]
    pub(super) has_previous: Cell<bool>,
    /// Whether one comes after it.
    #[property(get)]
    pub(super) has_next: Cell<bool>,
    /// Whether a picture is shown, which the commands on it need.
    #[property(get)]
    pub(super) has_picture: Cell<bool>,
    /// Where the decode helper is.
    pub(super) helper: RefCell<PathBuf>,
    /// The picture's file, once one is opened.
    pub(super) path: RefCell<Option<PathBuf>>,
    /// Its folder's pictures, in their order.
    pub(super) folder: RefCell<Option<Folder>>,
    /// What the view shows of it and where.
    pub(super) viewport: RefCell<Option<Viewport>>,
    /// The helper decoding it.
    pub(super) source: RefCell<Option<Source>>,
    /// The number of the picture opened last: an answer for an earlier
    /// one is dropped.
    pub(super) generation: Cell<u64>,
    /// Whether the whole picture is asked for now.
    pub(super) asking_whole: Cell<bool>,
    /// Whether the whole picture was asked for and did not come: it is not
    /// asked again for this picture.
    pub(super) whole_failed: Cell<bool>,
    /// The area the view is drawn in, in logical pixels, and its scale.
    pub(super) area: Cell<(f64, f64, f64)>,
}

#[glib::object_subclass]
impl ObjectSubclass for Viewer {
    const NAME: &'static str = "AtomosImageViewerViewer";
    type Type = super::Viewer;
}

#[glib::derived_properties]
impl ObjectImpl for Viewer {
    /// `moved`: what the view shows changed -- its frame, its zoom, its
    /// place or its turns -- and the picture is drawn anew.
    fn signals() -> &'static [glib::subclass::Signal] {
        static SIGNALS: LazyLock<Vec<glib::subclass::Signal>> =
            LazyLock::new(|| vec![glib::subclass::Signal::builder("moved").build()]);
        &SIGNALS
    }
}
