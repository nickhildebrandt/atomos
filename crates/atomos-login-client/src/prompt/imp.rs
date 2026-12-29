// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The prompt's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::RefCell;

use adw::subclass::prelude::*;

/// The prompt's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/prompt.ui")]
pub struct Prompt {
    /// The person: the avatar and the name.
    #[template_child]
    pub(super) person: TemplateChild<gtk::Box>,
    /// The person's avatar: the name's initials.
    #[template_child]
    pub(super) avatar: TemplateChild<adw::Avatar>,
    /// The person's name.
    #[template_child]
    pub(super) name: TemplateChild<gtk::Label>,
    /// The row of the back button, the entry and the spinner's well.
    #[template_child]
    pub(super) row: TemplateChild<gtk::Box>,
    /// The button that goes back to the list.
    #[template_child]
    pub(super) back: TemplateChild<gtk::Button>,
    /// The two entries, one shown.
    #[template_child]
    pub(super) entries: TemplateChild<gtk::Stack>,
    /// The entry of a secret: a password.
    #[template_child]
    pub(super) password: TemplateChild<gtk::PasswordEntry>,
    /// The entry of a visible answer: a name, a code.
    #[template_child]
    pub(super) visible: TemplateChild<gtk::Entry>,
    /// The spinner, while the daemon is awaited.
    #[template_child]
    pub(super) spinner: TemplateChild<adw::Spinner>,
    /// The message line.
    #[template_child]
    pub(super) message: TemplateChild<gtk::Label>,
    /// Whether the message line counts a wait down.
    pub(super) counting: std::cell::Cell<bool>,
    /// The password entry's buffer, which keeps what is typed.
    pub(super) buffer: std::cell::OnceCell<crate::password_buffer::PasswordBuffer>,
    /// The message's fade once the person types, made at its first use.
    pub(super) fading: std::cell::OnceCell<atomos_desktop_kit::motion::FadeOut>,
    /// What the prompt tells its program.
    pub(super) handlers: RefCell<super::Handlers>,
}

#[glib::object_subclass]
impl ObjectSubclass for Prompt {
    const NAME: &'static str = "AtomosLoginPrompt";
    type Type = super::Prompt;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Prompt {
    fn constructed(&self) {
        self.parent_constructed();
        let prompt = self.obj();
        prompt.connected();
    }
}

impl WidgetImpl for Prompt {}

impl BoxImpl for Prompt {}
