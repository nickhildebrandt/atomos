// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-standalone.vala`, `data/ui/world-standalone.ui`; ported
//! to Rust as gtk-rs's subclass.
//!
//! The standalone page's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::RefCell;

use adw::subclass::prelude::*;
use atomos_desktop_kit::motion;
use glib::prelude::*;

use crate::world_item::WorldItem;

/// The standalone page's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::WorldStandalone)]
#[template(file = "../../data/ui/world_standalone.ui")]
pub struct WorldStandalone {
    /// The large time and the small one.
    #[template_child]
    pub(super) stack: TemplateChild<gtk::Stack>,
    /// The clock shown.
    #[property(get, set, nullable)]
    pub(super) item: RefCell<Option<WorldItem>>,
}

#[glib::object_subclass]
impl ObjectSubclass for WorldStandalone {
    const NAME: &'static str = "AtomosClocksWorldStandalone";
    type Type = super::WorldStandalone;
    type ParentType = adw::BreakpointBin;

    fn class_init(class: &mut Self::Class) {
        WorldItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for WorldStandalone {
    fn constructed(&self) {
        self.parent_constructed();
        // The large time and the small are one clock's two sizes, which a
        // breakpoint chooses as the window is resized: they change at once.
        motion::instant(&self.stack);
    }
}

impl WidgetImpl for WorldStandalone {}
impl BreakpointBinImpl for WorldStandalone {}
