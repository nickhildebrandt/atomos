// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/components/polkitAgent.js`; ported to Rust as GTK 4's
//! template subclass, the identities' list added.
//!
//! The authentication dialog's subclass.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

/// The authentication dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/dialog.ui")]
pub struct Dialog {
    /// The title.
    #[template_child]
    pub(super) heading: TemplateChild<gtk::Label>,
    /// The action's message, polkitd's.
    #[template_child]
    pub(super) description: TemplateChild<gtk::Label>,
    /// The identity's avatar.
    #[template_child]
    pub(super) avatar: TemplateChild<adw::Avatar>,
    /// The identity's name, where one is offered.
    #[template_child]
    pub(super) person: TemplateChild<gtk::Label>,
    /// The identities, where more than one is offered.
    #[template_child]
    pub(super) identities: TemplateChild<gtk::DropDown>,
    /// Where the answer is typed.
    #[template_child]
    pub(super) entry: TemplateChild<gtk::PasswordEntry>,
    /// An error.
    #[template_child]
    pub(super) error: TemplateChild<gtk::Label>,
    /// An information.
    #[template_child]
    pub(super) info: TemplateChild<gtk::Label>,
    /// What ends the request unauthenticated.
    #[template_child]
    pub(super) cancel: TemplateChild<gtk::Button>,
    /// What gives the answer.
    #[template_child]
    pub(super) authenticate: TemplateChild<gtk::Button>,
    /// The names shown of the identities, in their order.
    pub(super) names: RefCell<Vec<String>>,
    /// Whether the dialog was shown.
    pub(super) presented: Cell<bool>,
    /// What the dialog tells the agent.
    pub(super) handlers: RefCell<super::Handlers>,
}

#[glib::object_subclass]
impl ObjectSubclass for Dialog {
    const NAME: &'static str = "AtomosPolkitAgentDialog";
    type Type = super::Dialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Dialog {
    fn constructed(&self) {
        self.parent_constructed();
        let dialog = self.obj();
        // Shown by its peek icon and copied, the password is copied marked
        // as a secret, which the clipboard's history never keeps.
        atomos_desktop_kit::clipboard::guard(&self.entry);
        self.entry.connect_changed(glib::clone!(
            #[weak]
            dialog,
            move |_| dialog.judged()
        ));
        self.entry.connect_activate(glib::clone!(
            #[weak]
            dialog,
            move |_| dialog.answer()
        ));
        self.authenticate.connect_clicked(glib::clone!(
            #[weak]
            dialog,
            move |_| dialog.answer()
        ));
        self.cancel.connect_clicked(glib::clone!(
            #[weak]
            dialog,
            move |_| {
                dialog.close();
            }
        ));
        self.identities.connect_selected_notify(glib::clone!(
            #[weak]
            dialog,
            move |_| dialog.chosen()
        ));
        dialog.connect_closed(super::Dialog::closed);
    }
}

impl WidgetImpl for Dialog {}

impl AdwDialogImpl for Dialog {}
