// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The caption item's subclass.

use std::cell::{Cell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The caption item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::CaptionItem)]
pub struct CaptionItem {
    /// The window's title.
    #[property(get, construct_only)]
    pub(super) title: RefCell<String>,
    /// Its app's icon.
    #[property(get, construct_only)]
    pub(super) icon: RefCell<Option<gio::Icon>>,
    /// The window's number.
    pub(super) window: Cell<u32>,
    /// Its slot's full width, in logical pixels.
    pub(super) width: Cell<u32>,
}

#[glib::object_subclass]
impl ObjectSubclass for CaptionItem {
    const NAME: &'static str = "AtomosShellCaptionItem";
    type Type = super::CaptionItem;
}

#[glib::derived_properties]
impl ObjectImpl for CaptionItem {}
