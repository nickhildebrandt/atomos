// SPDX-License-Identifier: GPL-3.0-or-later

//! The world face's subclass.

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;

use adw::subclass::prelude::*;
use glib::subclass::Signal;
use gtk::prelude::*;

use crate::clock::Clock;
use crate::world_item::WorldItem;

/// The world face's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/world_face.ui")]
pub struct WorldFace {
    /// The empty page or the list.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The empty page: the machine's own time, and the button that adds a
    /// clock.
    #[template_child]
    pub(super) empty_view: TemplateChild<adw::StatusPage>,
    /// The list of clocks.
    #[template_child]
    pub(super) listbox: TemplateChild<gtk::ListBox>,
    /// The clocks, in the order they were added.
    pub(super) clocks: OnceCell<gio::ListStore>,
    /// The clock they read.
    pub(super) clock: OnceCell<Clock>,
    /// The readings of zones it started, aborted with the face (R12.3).
    pub(super) reading: RefCell<Vec<glib::JoinHandle<()>>>,
    /// How many of them have not answered yet.
    pub(super) pending: Cell<u32>,
}

#[glib::object_subclass]
impl ObjectSubclass for WorldFace {
    const NAME: &'static str = "AtomosClocksWorldFace";
    type Type = super::WorldFace;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.install_action(
            "world.show",
            Some(glib::VariantTy::STRING),
            |face, _, place| {
                if let Some(item) = place
                    .and_then(glib::Variant::str)
                    .and_then(|place| face.item(place))
                {
                    face.emit_by_name::<()>("show-standalone", &[&item]);
                }
            },
        );
        class.install_action(
            "world.remove",
            Some(glib::VariantTy::STRING),
            |face, _, place| {
                if let Some(item) = place
                    .and_then(glib::Variant::str)
                    .and_then(|place| face.item(place))
                {
                    face.remove(&item.identifier());
                }
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for WorldFace {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // A clock is to be shown on the standalone page.
                Signal::builder("show-standalone")
                    .param_types([WorldItem::static_type()])
                    .build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn dispose(&self) {
        for reading in self.reading.take() {
            reading.abort();
        }
    }
}

impl WidgetImpl for WorldFace {}
impl BinImpl for WorldFace {}
