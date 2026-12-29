// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/components/polkitAgent.js`; ported to Rust on GTK 4 and
//! libadwaita, the identities a list and the avatar the name's initials.
//!
//! The authentication dialog: GNOME Shell's `AuthenticationDialog`
//! (`js/ui/components/polkitAgent.js`) on GTK 4 and libadwaita.
//!
//! What it shows, as GNOME Shell shows it: "Authentication Required" and
//! the action's message from polkitd; the identity's avatar and name --
//! "Administrator" for root; the entry, hidden until PAM asks, its hint
//! PAM's prompt; an error and an information below it, each replacing the
//! other; Cancel and Authenticate in a row, Authenticate open once
//! something is typed. Escape and Cancel dismiss it.
//!
//! **Departures.** Where polkitd offers more than one identity, a list
//! offers them, the one GNOME Shell would take chosen first
//! (`accounts::chosen`); GNOME Shell takes that one alone. The avatar is
//! the name's initials: atomos has no `AccountsService`, whose picture
//! GNOME Shell shows. An answer the helper would cut is refused here
//! (the model's `helper::answer`).
//!
//! The dialog decides nothing: the agent's [`crate::authentication`] tells
//! it what to show, and it tells the agent what the person did through its
//! [`Handlers`].

mod imp;

use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::label;
use atomos_polkit_agent_model::accounts::Identity;
use atomos_polkit_agent_model::text;

use crate::messages::{self, translated};

glib::wrapper! {
    /// The authentication dialog.
    pub struct Dialog(ObjectSubclass<imp::Dialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// What the dialog tells the agent: nothing, until it is connected and
/// once it is finished.
pub struct Handlers {
    /// The person gave an answer.
    pub answered: Rc<dyn Fn(String)>,
    /// The person chose another identity, by its index.
    pub chosen: Rc<dyn Fn(usize)>,
    /// The person dismissed the dialog.
    pub dismissed: Rc<dyn Fn()>,
}

impl Default for Handlers {
    fn default() -> Self {
        Self {
            answered: Rc::new(drop::<String>),
            chosen: Rc::new(drop::<usize>),
            dismissed: Rc::new(|| ()),
        }
    }
}

impl std::fmt::Debug for Handlers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Handlers")
    }
}

impl Dialog {
    /// A dialog for an action polkitd describes as `message`, to
    /// authenticate as one of `identities`, `chosen` first.
    #[must_use]
    pub fn new(message: &str, identities: &[Identity], chosen: usize) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let title = translated(text::AUTHENTICATION_REQUIRED);
        dialog.set_title(&title);
        imp.heading.set_label(&title);
        imp.description.set_label(message);
        label::set_button(&*imp.cancel, messages::CANCEL, translated);
        label::set_button(&*imp.authenticate, messages::AUTHENTICATE, translated);
        let names: Vec<String> = identities
            .iter()
            .map(|identity| {
                if identity.root() {
                    translated(text::ADMINISTRATOR)
                } else {
                    identity.name.clone()
                }
            })
            .collect();
        let several = names.len() > 1;
        imp.person.set_visible(!several);
        imp.identities.set_visible(several);
        imp.identities
            .update_property(&[gtk::accessible::Property::Label(&translated(
                text::IDENTITY,
            ))]);
        let list: Vec<&str> = names.iter().map(String::as_str).collect();
        imp.names.replace(names.clone());
        imp.identities.set_model(Some(&gtk::StringList::new(&list)));
        imp.identities
            .set_selected(u32::try_from(chosen).unwrap_or_default());
        dialog.shown_identity(chosen);
        dialog
    }

    /// Hands what the person does to `handlers`.
    pub fn connect(&self, handlers: Handlers) {
        self.imp().handlers.replace(handlers);
    }

    /// Shows the dialog on its own, as the prompt of the session; once.
    pub fn show(&self) {
        if self.imp().presented.replace(true) {
            return;
        }
        self.present(None::<&gtk::Widget>);
    }

    /// Shows the identity of index `index`: its avatar and its name.
    fn shown_identity(&self, index: usize) {
        let imp = self.imp();
        let names = imp.names.borrow();
        let name = names.get(index).map_or("", String::as_str);
        imp.person.set_label(name);
        imp.avatar.set_text(Some(name));
    }

    /// Opens the entry for PAM's prompt: empty, its hint `hint`, what is
    /// typed shown where `echo` says so. The peek icon stays: GTK's password
    /// entry hides what is typed when its icon is taken away, so an echoed
    /// prompt is the entry with its text shown, which the person may hide.
    pub fn show_prompt(&self, hint: &str, echo: bool) {
        let imp = self.imp();
        imp.entry.set_text("");
        imp.entry.set_placeholder_text(Some(hint));
        imp.entry
            .update_property(&[gtk::accessible::Property::Label(hint)]);
        // GTK's password entry types into a text, always.
        let typed = imp
            .entry
            .delegate()
            .and_downcast::<gtk::Text>()
            .unwrap_or_default();
        typed.set_visibility(echo);
        imp.entry.set_visible(true);
        imp.entry.set_sensitive(true);
        self.judged();
        imp.entry.grab_focus();
    }

    /// Shows an error, and hides the information; the entry is emptied.
    pub fn show_error(&self, text: &str) {
        let imp = self.imp();
        imp.entry.set_text("");
        imp.error.set_label(text);
        imp.error.set_visible(true);
        imp.info.set_visible(false);
    }

    /// Shows an information, and hides the error; the entry is emptied.
    pub fn show_info(&self, text: &str) {
        let imp = self.imp();
        imp.entry.set_text("");
        imp.info.set_label(text);
        imp.info.set_visible(true);
        imp.error.set_visible(false);
    }

    /// Hides the error and the information, and closes the entry while
    /// the answer is judged.
    pub fn show_waiting(&self) {
        let imp = self.imp();
        imp.error.set_visible(false);
        imp.info.set_visible(false);
        imp.entry.set_sensitive(false);
        imp.authenticate.set_sensitive(false);
    }

    /// Hides the entry, and leaves the cancel and the identities: the
    /// conversation stopped with nothing to try again with.
    pub fn show_stopped(&self) {
        let imp = self.imp();
        imp.entry.set_visible(false);
        imp.authenticate.set_sensitive(false);
        imp.cancel.grab_focus();
    }

    /// Closes the dialog for the agent: no dismissal is said.
    pub fn finish(&self) {
        // What the closing would say is said to nobody.
        self.imp().handlers.replace(Handlers::default());
        self.force_close();
    }

    /// Authenticate is open while the entry is open and something is
    /// typed in it.
    fn judged(&self) {
        let imp = self.imp();
        imp.authenticate.set_sensitive(
            imp.entry.is_sensitive() && imp.entry.is_visible() && !imp.entry.text().is_empty(),
        );
    }

    /// The person gives what is typed as the answer, where Authenticate is
    /// open.
    fn answer(&self) {
        let imp = self.imp();
        if !imp.authenticate.is_sensitive() {
            return;
        }
        let typed = imp.entry.text().to_string();
        // Out of the entry as soon as it is taken: it is not held while the
        // helper judges it.
        imp.entry.set_text("");
        // Taken out first: what a handler does may finish the dialog.
        let answered = imp.handlers.borrow().answered.clone();
        answered(typed);
    }

    /// The person chose the identity selected in the list.
    fn chosen(&self) {
        let imp = self.imp();
        let index = usize::try_from(imp.identities.selected()).unwrap_or_default();
        self.shown_identity(index);
        let chosen = imp.handlers.borrow().chosen.clone();
        chosen(index);
    }

    /// The dialog closed: a dismissal, unless the agent closed it.
    pub(crate) fn closed(&self) {
        let dismissed = self.imp().handlers.borrow().dismissed.clone();
        dismissed();
    }

    /// The entry, for a test to type in.
    #[must_use]
    pub fn entry(&self) -> gtk::PasswordEntry {
        self.imp().entry.get()
    }

    /// The Authenticate button.
    #[must_use]
    pub fn authenticate_button(&self) -> gtk::Button {
        self.imp().authenticate.get()
    }

    /// The Cancel button.
    #[must_use]
    pub fn cancel_button(&self) -> gtk::Button {
        self.imp().cancel.get()
    }

    /// The error's line.
    #[must_use]
    pub fn error_label(&self) -> gtk::Label {
        self.imp().error.get()
    }

    /// The information's line.
    #[must_use]
    pub fn info_label(&self) -> gtk::Label {
        self.imp().info.get()
    }

    /// The identity's name, where one is offered.
    #[must_use]
    pub fn person_label(&self) -> gtk::Label {
        self.imp().person.get()
    }

    /// The list of identities, where more than one is offered.
    #[must_use]
    pub fn identity_list(&self) -> gtk::DropDown {
        self.imp().identities.get()
    }

    /// The avatar.
    #[must_use]
    pub fn avatar(&self) -> adw::Avatar {
        self.imp().avatar.get()
    }
}
