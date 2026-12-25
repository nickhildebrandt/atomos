// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::RefCell;

use adw::subclass::prelude::*;
use atomos_login_client::prompt::Prompt;
use glib::prelude::StaticTypeExt as _;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// The top bar's clock.
    #[template_child]
    pub(super) clock: TemplateChild<gtk::Label>,
    /// The top bar's accessibility menu.
    #[template_child]
    pub(super) accessibility: TemplateChild<gtk::MenuButton>,
    /// The top bar's power menu.
    #[template_child]
    pub(super) power: TemplateChild<gtk::MenuButton>,
    /// The pages: nothing yet, the people, the prompt.
    #[template_child]
    pub(super) pages: TemplateChild<adw::ViewStack>,
    /// The list of people.
    #[template_child]
    pub(super) people: TemplateChild<gtk::ListBox>,
    /// "Not listed?".
    #[template_child]
    pub(super) not_listed: TemplateChild<gtk::Button>,
    /// The prompt.
    #[template_child]
    pub(super) prompt: TemplateChild<Prompt>,
    /// The power menu's acts and their actions.
    pub(super) acts: RefCell<Vec<(crate::power::Act, gio::SimpleAction)>>,
    /// What the window tells the greeter.
    pub(super) handlers: RefCell<super::Handlers>,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosGreeterWindow";
    type Type = super::Window;
    type ParentType = adw::Window;

    fn class_init(class: &mut Self::Class) {
        Prompt::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().connected();
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {}

impl AdwWindowImpl for Window {}
