// SPDX-License-Identifier: GPL-3.0-or-later

//! The page item's subclass: its page and its properties.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_document_scanner_model::page::Page;

/// The page item's subclass. Each property says its every change: the
/// page's view is measured by its rotation and drawn by its crop, and a
/// property declared to notify only when its setter says so -- as the
/// derived setters never do -- left a turned page measured upright, in
/// a cell as narrow as the page before (2026-12-23).
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::PageItem)]
pub struct PageItem {
    /// The model's page.
    pub(super) page: RefCell<Option<Page>>,
    /// The page reduced for the screen, upright as scanned; none until it
    /// is decoded.
    #[property(get, set, nullable)]
    texture: RefCell<Option<gtk::gdk::Texture>>,
    /// Its rotation, clockwise, in degrees.
    #[property(get, set)]
    rotation: Cell<u32>,
    /// Whether it is cropped.
    #[property(get, set)]
    has_crop: Cell<bool>,
    /// The crop's left edge, a fraction of the page's width as shown.
    #[property(get, set)]
    crop_x: Cell<f64>,
    /// Its top edge, a fraction of the height.
    #[property(get, set)]
    crop_y: Cell<f64>,
    /// Its width, a fraction.
    #[property(get, set)]
    crop_width: Cell<f64>,
    /// Its height, a fraction.
    #[property(get, set)]
    crop_height: Cell<f64>,
}

#[glib::object_subclass]
impl ObjectSubclass for PageItem {
    const NAME: &'static str = "AtomosDocumentScannerPageItem";
    type Type = super::PageItem;
}

#[glib::derived_properties]
impl ObjectImpl for PageItem {}
