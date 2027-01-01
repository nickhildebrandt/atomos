// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/page-view.vala`; ported to Rust as the page item's GObject subclass,
//! each property told only when it changes.
//!
//! The page item's subclass: its page and its properties.
//!
//! A property flagged `explicit_notify` is told only by its setter: GObject
//! leaves the notification to it, and a setter the `Properties` derive
//! writes gives none. Each setter here tells, and only when the value
//! changes. Without them a page turned was never told to its view, which
//! kept the width GTK had measured, and cached, for the page upright --
//! until a layout at another height measured it afresh.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_document_scanner_model::page::Page;

/// The page item's subclass.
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
    #[property(get, set = Self::set_rotation, explicit_notify)]
    rotation: Cell<u32>,
    /// Whether it is cropped.
    #[property(get, set = Self::set_has_crop, explicit_notify)]
    has_crop: Cell<bool>,
    /// The crop's left edge, a fraction of the page's width as shown.
    #[property(get, set = Self::set_crop_x, explicit_notify)]
    crop_x: Cell<f64>,
    /// Its top edge, a fraction of the height.
    #[property(get, set = Self::set_crop_y, explicit_notify)]
    crop_y: Cell<f64>,
    /// Its width, a fraction.
    #[property(get, set = Self::set_crop_width, explicit_notify)]
    crop_width: Cell<f64>,
    /// Its height, a fraction.
    #[property(get, set = Self::set_crop_height, explicit_notify)]
    crop_height: Cell<f64>,
}

#[glib::object_subclass]
impl ObjectSubclass for PageItem {
    const NAME: &'static str = "AtomosDocumentScannerPageItem";
    type Type = super::PageItem;
}

impl PageItem {
    /// Sets the rotation, told where it changes.
    fn set_rotation(&self, rotation: u32) {
        if self.rotation.replace(rotation) != rotation {
            self.obj().notify_rotation();
        }
    }

    /// Sets whether it is cropped, told where it changes.
    fn set_has_crop(&self, has_crop: bool) {
        if self.has_crop.replace(has_crop) != has_crop {
            self.obj().notify_has_crop();
        }
    }

    /// Sets the crop's left edge, told where it changes.
    fn set_crop_x(&self, crop_x: f64) {
        if changed(&self.crop_x, crop_x) {
            self.obj().notify_crop_x();
        }
    }

    /// Sets the crop's top edge, told where it changes.
    fn set_crop_y(&self, crop_y: f64) {
        if changed(&self.crop_y, crop_y) {
            self.obj().notify_crop_y();
        }
    }

    /// Sets the crop's width, told where it changes.
    fn set_crop_width(&self, crop_width: f64) {
        if changed(&self.crop_width, crop_width) {
            self.obj().notify_crop_width();
        }
    }

    /// Sets the crop's height, told where it changes.
    fn set_crop_height(&self, crop_height: f64) {
        if changed(&self.crop_height, crop_height) {
            self.obj().notify_crop_height();
        }
    }
}

/// Sets `cell` to `value`; whether that changed it, bit for bit.
fn changed(cell: &Cell<f64>, value: f64) -> bool {
    cell.replace(value).to_bits() != value.to_bits()
}

#[glib::derived_properties]
impl ObjectImpl for PageItem {}
