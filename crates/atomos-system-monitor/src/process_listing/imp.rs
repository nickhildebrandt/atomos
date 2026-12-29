// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/memmaps.cpp`, `src/openfiles.cpp`; ported to Rust as
//! a GTK 4 subclass of one dialog for both lists.
//!
//! The process listing dialog's subclass: its template's children, the
//! process and list it shows, and its reading.

use std::cell::{Cell, OnceCell, RefCell};

use adw::subclass::prelude::*;
use atomos_system_monitor_model::signal::Target;

use super::Listing;
use crate::sampler::Sampler;

/// The process listing dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/process_listing.ui")]
pub struct ProcessListing {
    /// The list's title, and the process as its subtitle.
    #[template_child]
    pub(super) window_title: TemplateChild<adw::WindowTitle>,
    /// What is said when the process has ended or cannot be read.
    #[template_child]
    pub(super) banner: TemplateChild<adw::Banner>,
    /// The list.
    #[template_child]
    pub(super) column_view: TemplateChild<gtk::ColumnView>,
    /// Its rows, as sorted and shown.
    #[template_child]
    pub(super) shown: TemplateChild<gtk::NoSelection>,
    /// Its rows, as read.
    #[template_child]
    pub(super) rows: TemplateChild<gio::ListStore>,
    /// Which list it shows.
    pub(super) listing: Cell<Listing>,
    /// Where the list is read.
    pub(super) sampler: OnceCell<Sampler>,
    /// The process.
    pub(super) target: OnceCell<Target>,
    /// Whether the list is being read.
    pub(super) reading: Cell<bool>,
    /// The timer that reads it again, while the dialog is open.
    pub(super) timer: RefCell<Option<glib::SourceId>>,
}

#[glib::object_subclass]
impl ObjectSubclass for ProcessListing {
    const NAME: &'static str = "AtomosSystemMonitorProcessListing";
    type Type = super::ProcessListing;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for ProcessListing {
    fn dispose(&self) {
        self.obj().stop();
    }
}

impl WidgetImpl for ProcessListing {}

impl AdwDialogImpl for ProcessListing {
    fn closed(&self) {
        self.obj().stop();
        self.parent_closed();
    }
}
