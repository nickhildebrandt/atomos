// SPDX-License-Identifier: GPL-3.0-or-later

//! The location dialog's subclass.

use std::cell::{OnceCell, RefCell};
use std::sync::LazyLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use glib::subclass::Signal;

use crate::clock::Clock;
use crate::location_item::LocationItem;
use crate::world_face::WorldFace;

/// The location dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::LocationDialog)]
#[template(file = "../../data/ui/location_dialog.ui")]
pub struct LocationDialog {
    /// The bar that holds the search entry, kept open.
    #[template_child]
    pub(super) search_bar: TemplateChild<gtk::SearchBar>,
    /// The search entry.
    #[template_child]
    pub(super) location_entry: TemplateChild<gtk::SearchEntry>,
    /// The empty, no-results and results pages.
    #[template_child]
    pub(super) stack: TemplateChild<gtk::Stack>,
    /// The results.
    #[template_child]
    pub(super) listbox: TemplateChild<gtk::ListBox>,
    /// The results' items.
    pub(super) results: OnceCell<gio::ListStore>,
    /// The chosen result, which "Add" adds.
    pub(super) chosen: RefCell<Option<LocationItem>>,
    /// The search under way, its results' zones being read; aborted when
    /// another is typed, and with the dialog (R12.3).
    pub(super) searching: RefCell<Option<glib::JoinHandle<()>>>,
    /// The clock the differences are read at.
    #[property(get, set, construct_only)]
    pub(super) clock: OnceCell<Clock>,
    /// The face whose clocks are marked as added.
    #[property(get, set, construct_only)]
    pub(super) face: OnceCell<WorldFace>,
}

#[glib::object_subclass]
impl ObjectSubclass for LocationDialog {
    const NAME: &'static str = "AtomosClocksLocationDialog";
    type Type = super::LocationDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.install_action("location.add", None, |dialog, _, _| dialog.add());
        class.install_action("location.cancel", None, |dialog, _, _| {
            dialog.close();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for LocationDialog {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // The chosen place is to be added; its identifier.
                Signal::builder("location-added")
                    .param_types([String::static_type()])
                    .build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        self.obj().wire();
    }

    fn dispose(&self) {
        if let Some(searching) = self.searching.take() {
            searching.abort();
        }
    }
}

impl WidgetImpl for LocationDialog {}
impl AdwDialogImpl for LocationDialog {}
