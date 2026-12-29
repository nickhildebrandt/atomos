// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-location-dialog.vala`,
//! `data/ui/world-location-dialog.ui`; ported to Rust as gtk-rs's subclass, laid out anew
//! without Cancel and Add.
//!
//! The location dialog's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{OnceCell, RefCell};
use std::sync::LazyLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::motion;
use glib::subclass::Signal;

use crate::clock::Clock;
use crate::world_face::WorldFace;

/// The location dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::LocationDialog)]
#[template(file = "../../data/ui/location_dialog.ui")]
pub struct LocationDialog {
    /// The search entry.
    #[template_child]
    pub(super) location_entry: TemplateChild<gtk::SearchEntry>,
    /// The empty, no-results and results pages.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The results.
    #[template_child]
    pub(super) listbox: TemplateChild<gtk::ListBox>,
    /// The results' items.
    pub(super) results: OnceCell<gio::ListStore>,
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
                // A place was chosen, to be added; its identifier.
                Signal::builder("location-added")
                    .param_types([String::static_type()])
                    .build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        motion::content(&self.stack);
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
