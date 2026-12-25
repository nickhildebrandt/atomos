// SPDX-License-Identifier: Apache-2.0

//! The indicator's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::Placement;
use crate::application::Watch;
use crate::operations::Operations;
use crate::operations::pie::Pie;

/// The indicator's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Indicator)]
#[template(file = "../../../data/ui/indicator.ui")]
pub struct Indicator {
    /// Where it sits: a header bar's end, or a sidebar's bottom.
    #[property(get, set = Self::set_placement, explicit_notify, builder(Placement::Header))]
    pub(super) placement: Cell<Placement>,
    /// The button that opens the list of operations.
    #[template_child]
    pub(super) button: TemplateChild<gtk::MenuButton>,
    /// Every operation shown, with its Cancel.
    #[template_child]
    pub(super) list: TemplateChild<gtk::ListBox>,
    /// The button's face: the pie, or the first operations.
    #[template_child]
    pub(super) face: TemplateChild<gtk::Stack>,
    /// The pie of all the work shown, in a header bar.
    #[template_child]
    pub(super) aggregate: TemplateChild<Pie>,
    /// The first operations, at a sidebar's bottom.
    #[template_child]
    pub(super) summary: TemplateChild<gtk::ListBox>,
    /// That more operations are shown than the sidebar lists.
    #[template_child]
    pub(super) overflow: TemplateChild<gtk::Label>,
    /// The operations it shows, while it is in an app's window.
    pub(super) operations: RefCell<Option<Operations>>,
    /// Its parts bound to them, undone when it leaves the window.
    pub(super) bindings: RefCell<Vec<glib::Binding>>,
    /// The watch of its window's application, which a window made of a
    /// template gets after it is rooted.
    pub(super) watch: Watch,
}

#[glib::object_subclass]
impl ObjectSubclass for Indicator {
    const NAME: &'static str = "AtomosKitIndicator";
    type Type = super::Indicator;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        Pie::ensure_type();
        class.bind_template();
        class.set_layout_manager_type::<gtk::BinLayout>();
        class.set_css_name("operations-indicator");
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Indicator {
    fn constructed(&self) {
        self.parent_constructed();
        // The face is the button's: it changes at once.
        crate::motion::instant(&self.face);
        self.obj().placed();
        crate::accessible::name_toggle(&self.button);
    }

    fn dispose(&self) {
        self.dispose_template();
    }
}

impl WidgetImpl for Indicator {
    fn root(&self) {
        self.parent_root();
        self.obj().attached();
        self.watch.watch(&*self.obj(), super::Indicator::attached);
    }

    fn unroot(&self) {
        self.watch.stop();
        self.obj().detached();
        self.parent_unroot();
    }
}

impl Indicator {
    /// Moves it.
    fn set_placement(&self, placement: Placement) {
        if self.placement.replace(placement) != placement {
            self.obj().placed();
            self.obj().notify_placement();
        }
    }
}
