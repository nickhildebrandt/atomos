// SPDX-License-Identifier: Apache-2.0

//! The empty state's subclass: its template's status page and button,
//! bound to its four properties.

use std::cell::RefCell;

use adw::subclass::prelude::*;
use gtk::prelude::*;

/// The empty state's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::EmptyState)]
#[template(file = "../../data/ui/empty_state.ui")]
pub struct EmptyState {
    /// The status page's symbolic icon.
    #[property(get, set)]
    pub(super) icon_name: RefCell<String>,
    /// The status page's title: what is not there, "No Alarms".
    #[property(get, set)]
    pub(super) title: RefCell<String>,
    /// The button's label, with its mnemonic: "_Add Alarm".
    #[property(get, set)]
    pub(super) label: RefCell<String>,
    /// The button's detailed action, the one the header's "+" runs too.
    #[property(get, set, nullable)]
    pub(super) action_name: RefCell<Option<String>>,
    /// The status page.
    #[template_child]
    pub(super) status_page: TemplateChild<adw::StatusPage>,
    /// The button.
    #[template_child]
    pub(super) button: TemplateChild<gtk::Button>,
}

#[glib::object_subclass]
impl ObjectSubclass for EmptyState {
    const NAME: &'static str = "AtomosKitEmptyState";
    type Type = super::EmptyState;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for EmptyState {}

impl WidgetImpl for EmptyState {
    fn grab_focus(&self) -> bool {
        self.button.grab_focus()
    }
}

impl BinImpl for EmptyState {}
