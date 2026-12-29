// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/page-view.vala`; ported to Rust as a view model of a page, its
//! picture decoded and reduced once on a worker, its turn the view's transform.
//!
//! A page of the document as the window shows it (the view model of a
//! page, R4.2): the model's [`Page`], and what the page's view draws --
//! the page reduced for the screen, upright as scanned, its rotation, and
//! its crop as fractions of the page as shown.
//!
//! The picture is decoded and reduced once, on a worker thread, when the
//! page is taken in (`Window`'s pages); turning it is the view's
//! transform, so that a rotation decodes nothing again.

mod imp;

use adw::subclass::prelude::*;
use atomos_document_scanner_model::page::Page;

glib::wrapper! {
    /// A page of the document as the window shows it.
    pub struct PageItem(ObjectSubclass<imp::PageItem>);
}

/// The longest side of a page's picture on the screen, in pixels: a page
/// fills a window's height at twice its scale and no more.
pub const PREVIEW_PIXELS: u32 = 1600;

impl PageItem {
    /// The item of `page`, its picture still to come.
    #[must_use]
    pub fn new(page: Page) -> Self {
        let item: Self = glib::Object::new();
        item.show(page);
        item
    }

    /// The model's page; none only before [`PageItem::new`] gave it one.
    #[must_use]
    pub fn page(&self) -> Option<Page> {
        self.imp().page.borrow().clone()
    }

    /// Shows `page`: its rotation and crop.
    pub fn show(&self, page: Page) {
        let (width, height) = (f64::from(page.width()), f64::from(page.height()));
        let rectangle = page.crop().map(|crop| crop.rectangle);
        self.set_rotation(page.rotation().degrees());
        self.set_has_crop(rectangle.is_some());
        if let Some(rectangle) = rectangle {
            self.set_crop_x(f64::from(rectangle.x) / width);
            self.set_crop_y(f64::from(rectangle.y) / height);
            self.set_crop_width(f64::from(rectangle.width) / width);
            self.set_crop_height(f64::from(rectangle.height) / height);
        }
        self.imp().page.replace(Some(page));
    }
}
