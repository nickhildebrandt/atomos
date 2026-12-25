// SPDX-License-Identifier: Apache-2.0

//! The row's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::operations::Operation;
use crate::operations::pie::Pie;

/// The row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::OperationRow)]
#[template(file = "../../../data/ui/operation_row.ui")]
pub struct OperationRow {
    /// The operation it shows.
    #[property(get, set, construct_only)]
    pub(super) operation: OnceCell<Operation>,
    /// Whether it is a sidebar's face's: its title alone, without status
    /// or Cancel.
    #[property(get, set, construct_only)]
    pub(super) compact: Cell<bool>,
    /// Its pie, or the icon of how it ended.
    #[template_child]
    pub(super) mark: TemplateChild<gtk::Stack>,
    /// How far it is.
    #[template_child]
    pub(super) pie: TemplateChild<Pie>,
    /// How it ended.
    #[template_child]
    pub(super) icon: TemplateChild<gtk::Image>,
    /// What it is.
    #[template_child]
    pub(super) title: TemplateChild<gtk::Label>,
    /// How far it is, or its result.
    #[template_child]
    pub(super) status: TemplateChild<gtk::Label>,
    /// Its Cancel.
    #[template_child]
    pub(super) cancel: TemplateChild<gtk::Button>,
}

#[glib::object_subclass]
impl ObjectSubclass for OperationRow {
    const NAME: &'static str = "AtomosKitOperationRow";
    type Type = super::OperationRow;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        Pie::ensure_type();
        class.bind_template();
        class.set_layout_manager_type::<gtk::BinLayout>();
        class.install_action("operation.cancel", None, |row, _, _| {
            row.operation().cancel();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for OperationRow {
    fn constructed(&self) {
        self.parent_constructed();
        // The mark is a status icon's face: it changes at once.
        crate::motion::instant(&self.mark);
        self.obj().bound();
    }

    fn dispose(&self) {
        self.dispose_template();
        // The template's unnamed box is a child the template's own
        // disposal leaves.
        while let Some(child) = self.obj().first_child() {
            child.unparent();
        }
    }
}

impl WidgetImpl for OperationRow {
    fn root(&self) {
        self.parent_root();
        self.obj().named();
    }
}
