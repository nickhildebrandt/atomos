// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The window switcher's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::subclass::prelude::*;

use crate::state::State;

/// The window switcher's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/switcher.ui")]
#[properties(wrapper_type = super::Switcher)]
pub struct Switcher {
    /// What it shows.
    #[property(get, construct_only)]
    pub(super) state: RefCell<State>,
    /// The entries.
    #[template_child]
    pub(super) list: gtk::TemplateChild<gtk::ListView>,
}

#[glib::object_subclass]
impl ObjectSubclass for Switcher {
    const NAME: &'static str = "AtomosShellSwitcher";
    type Type = super::Switcher;
    type ParentType = gtk::Window;

    fn class_init(class: &mut Self::Class) {
        State::ensure_type();
        crate::app_item::AppItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Switcher {}

impl WidgetImpl for Switcher {}

impl WindowImpl for Switcher {}
