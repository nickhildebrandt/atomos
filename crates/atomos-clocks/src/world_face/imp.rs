// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-face.vala`, `data/ui/world-face.ui`; ported to Rust as
//! gtk-rs's subclass, its empty page the kit's empty state.
//!
//! The world face's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;

use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_kit::motion;
use glib::prelude::*;
use glib::subclass::Signal;

use crate::clock::Clock;
use crate::selection::Selection;
use crate::world_item::WorldItem;

/// The world face's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/world_face.ui")]
pub struct WorldFace {
    /// The empty page or the list.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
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
    /// The place asked to be shown before the clocks kept were read
    /// ([`super::WorldFace::locate`]), by its identifier.
    pub(super) asked: RefCell<Option<String>>,
    /// Whether it selects, and how many of its items are selected.
    pub(super) selection: Selection,
}

#[glib::object_subclass]
impl ObjectSubclass for WorldFace {
    const NAME: &'static str = "AtomosClocksWorldFace";
    type Type = super::WorldFace;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        EmptyState::ensure_type();
        class.bind_template();
        class.install_action(
            "world.show",
            Some(glib::VariantTy::STRING),
            |face, _, place| face.show(place.and_then(glib::Variant::str).unwrap_or_default()),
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

    fn constructed(&self) {
        self.parent_constructed();
        motion::content(&self.stack);
    }

    fn dispose(&self) {
        for reading in self.reading.take() {
            reading.abort();
        }
    }
}

impl WidgetImpl for WorldFace {}
impl BinImpl for WorldFace {}
