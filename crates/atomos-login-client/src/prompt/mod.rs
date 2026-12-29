// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/gdm/authPrompt.js`, `js/ui/userWidget.js`; ported to Rust on GTK 4
//! and libadwaita, every screen emptying the entry, a secret kept in wiped memory, the avatar the
//! name's initials, no wiggle, and Caps Lock said by GTK's entry.
//!
//! The prompt: GDM's `AuthPrompt` (`js/gdm/authPrompt.js`) with its
//! `UserWidget` (`js/ui/userWidget.js`), on GTK 4 and libadwaita.
//!
//! What it shows, as gnome-shell shows it: the person's avatar and name
//! above; a row of the back button, the entry -- a password entry for a
//! secret, an entry that shows what is typed for a visible answer -- and
//! the well the spinner turns in while the daemon judges; and the message
//! line, which fades once the person types and is told to a screen reader
//! at once.
//!
//! **Every screen empties the entry.** [`Prompt::show`] empties both
//! entries before anything else, and hides a password the person had made
//! visible: what was typed outlives no state of the model
//! (`atomos_greeter_model::conversation`, whose every change is a screen).
//! [`Prompt::empty`] is that one emptying alone, for what is typed to go
//! while the screen stays: a window told it is suspended.
//!
//! **A secret is kept, not copied.** The password entry types into a
//! [`PasswordBuffer`]: what the person types is kept in memory that
//! is wiped, GTK is given a mask of it, and [`Prompt::answer_with`] lends
//! the answer where it is kept to the call that writes it into wiped
//! memory again (`atomos_varlink::message::secret_call`). Shown by its peek
//! icon and copied, it is copied marked as a secret, which the clipboard's
//! history never keeps (`atomos_desktop_kit::clipboard::guard`).
//!
//! **Its words are the program's.** The prompt holds no translation domain:
//! [`Prompt::show`] is given the program's way to word what a screen shows,
//! so that the greeter and the lock screen each show it in their own.
//!
//! **Departures.** The avatar shows the name's initials, as the desktop's
//! polkit dialog does: atomos has no `AccountsService`, whose picture GDM
//! shows, and GDM's own fallback is a generic icon. The entry does not
//! wiggle on a failure: the desktop's one motion (decision 0257) has no
//! shake; the failure is said by the message line, and to a screen reader.
//! Caps Lock is said by GTK's password entry itself, by its indicator and
//! its tooltip, as every password entry of the desktop says it, where
//! gnome-shell's entry, which has none, puts a line under it.
//!
//! The prompt decides nothing: its program tells it what to show, and it
//! tells the program what the person did through its [`Handlers`].

mod imp;

use std::rc::Rc;

use adw::subclass::prelude::*;
use atomos_desktop_kit::clipboard;
use atomos_desktop_kit::motion::FadeOut;
use atomos_greeter_model::conversation::{Screen, Shown};
use atomos_greeter_model::text;
use gtk::prelude::*;

use crate::password_buffer::PasswordBuffer;

glib::wrapper! {
    /// The prompt.
    pub struct Prompt(ObjectSubclass<imp::Prompt>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

/// What the prompt tells its program: nothing, until it is connected.
pub struct Handlers {
    /// The person confirmed what is typed.
    pub answered: Rc<dyn Fn()>,
    /// The person went back.
    pub back: Rc<dyn Fn()>,
}

impl Default for Handlers {
    fn default() -> Self {
        Self {
            answered: Rc::new(|| ()),
            back: Rc::new(|| ()),
        }
    }
}

impl std::fmt::Debug for Handlers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Handlers")
    }
}

impl Default for Prompt {
    fn default() -> Self {
        Self::new()
    }
}

impl Prompt {
    /// A prompt that shows nothing yet.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Hands what the person does to `handlers`.
    pub fn connect(&self, handlers: Handlers) {
        self.imp().handlers.replace(handlers);
    }

    /// The signals of its parts heard, the password entry's buffer made.
    fn connected(&self) {
        let imp = self.imp();
        self.buffer();
        clipboard::guard(&imp.password);
        for entry in [
            imp.password.upcast_ref::<gtk::Editable>(),
            imp.visible.upcast_ref::<gtk::Editable>(),
        ] {
            entry.connect_changed(glib::clone!(
                #[weak(rename_to = prompt)]
                self,
                move |_| prompt.typing()
            ));
        }
        imp.password.connect_activate(glib::clone!(
            #[weak(rename_to = prompt)]
            self,
            move |_| prompt.answer()
        ));
        imp.visible.connect_activate(glib::clone!(
            #[weak(rename_to = prompt)]
            self,
            move |_| prompt.answer()
        ));
        imp.back.connect_clicked(glib::clone!(
            #[weak(rename_to = prompt)]
            self,
            move |_| prompt.went_back()
        ));
    }

    /// Shows `screen`'s person, entry, message and spinner, the entries
    /// emptied first, each text as `worded` words it in the person's
    /// language.
    pub fn show(&self, screen: &Screen, worded: &dyn Fn(&Shown) -> String) {
        let imp = self.imp();
        // Nothing typed outlives the state it was typed in.
        self.empty();
        match &screen.person {
            Some(person) => {
                let name = person.to_string();
                imp.avatar.set_text(Some(&name));
                imp.name.set_label(&name);
                imp.person.set_visible(true);
            }
            None => imp.person.set_visible(false),
        }
        imp.row.set_visible(screen.entry.is_some() || screen.busy);
        imp.back.set_visible(screen.back);
        imp.back
            .update_property(&[gtk::accessible::Property::Label(&worded(&Shown::Message(
                text::CANCEL,
            )))]);
        match &screen.entry {
            Some(entry) => {
                let shown_entry: gtk::Widget = if entry.secret {
                    imp.password.get().upcast()
                } else {
                    imp.visible.get().upcast()
                };
                imp.entries.set_visible_child(&shown_entry);
                imp.entries.set_visible(true);
                let hint = worded(&entry.hint);
                imp.password.set_placeholder_text(Some(&hint));
                imp.visible.set_placeholder_text(Some(&hint));
                for widget in [
                    imp.password.upcast_ref::<gtk::Widget>(),
                    imp.visible.upcast_ref::<gtk::Widget>(),
                ] {
                    widget.update_property(&[gtk::accessible::Property::Label(&hint)]);
                    widget.set_sensitive(entry.open);
                }
                if entry.open {
                    shown_entry.grab_focus();
                }
            }
            None => imp.entries.set_visible(false),
        }
        imp.spinner.set_visible(screen.busy);
        self.fading().stop();
        let line = screen
            .line
            .as_ref()
            .map(|line| (line.warning, worded(&line.text)));
        let said = line.as_ref().map_or("", |(_, text)| text.as_str());
        // A wait's seconds are told once, as it begins, not each second.
        let counting = screen
            .line
            .as_ref()
            .is_some_and(|line| matches!(line.text, Shown::Waiting(_)));
        let counted = imp.counting.replace(counting);
        if said != imp.message.label() && !said.is_empty() && !(counting && counted) {
            self.announce(said, gtk::AccessibleAnnouncementPriority::High);
        }
        imp.message.set_label(said);
        if line.is_some_and(|(warning, _)| warning) {
            imp.message.add_css_class("login-dialog-message-warning");
        } else {
            imp.message.remove_css_class("login-dialog-message-warning");
        }
    }

    /// Both entries emptied -- the password buffer's bytes wiped -- and a
    /// password the person had made visible hidden again: what every
    /// screen does first ([`Prompt::show`]), and what a program does where
    /// what is typed is to go while its screen stays, its window told it is
    /// suspended.
    pub fn empty(&self) {
        let imp = self.imp();
        imp.password.set_text("");
        imp.visible.set_text("");
        self.hidden_text().set_visibility(false);
    }

    /// `give` lent what is typed in the entry shown: the answer, which the
    /// program writes into its call to the daemon. A secret is lent where
    /// the password buffer keeps it; a visible answer, which the screen
    /// shows, as GTK gives it.
    pub fn answer_with(&self, give: impl FnOnce(&str)) {
        if self.secret() {
            self.buffer().with_text(give);
        } else {
            give(&self.imp().visible.text());
        }
    }

    /// The password entry's buffer, made the entry's at the first.
    fn buffer(&self) -> &PasswordBuffer {
        let imp = self.imp();
        imp.buffer
            .get_or_init(|| PasswordBuffer::kept_by(&imp.password))
    }

    /// The text the password entry types into, whose visibility its peek
    /// icon turns.
    fn hidden_text(&self) -> gtk::Text {
        // GTK's password entry types into a text, always.
        self.imp()
            .password
            .delegate()
            .and_downcast::<gtk::Text>()
            .unwrap_or_default()
    }

    /// Whether nothing is typed in the entry shown, told by its length:
    /// no copy of what is typed is made to tell it.
    fn nothing_typed(&self) -> bool {
        let imp = self.imp();
        if self.secret() {
            self.hidden_text().text_length() == 0
        } else {
            imp.visible.text_length() == 0
        }
    }

    /// The message's fade.
    fn fading(&self) -> &FadeOut {
        let imp = self.imp();
        imp.fading.get_or_init(|| FadeOut::new(&*imp.message))
    }

    /// Whether the entry shown is the password entry.
    fn secret(&self) -> bool {
        self.imp().entries.visible_child_name().as_deref() == Some("secret")
    }

    /// The person typed: the message has said its piece, and fades.
    fn typing(&self) {
        let imp = self.imp();
        if self.nothing_typed() || imp.message.label().is_empty() {
            return;
        }
        self.fading().play();
    }

    /// The person confirmed what is typed: told, where the entry is open,
    /// and for a secret where something is typed -- a stray Enter is no
    /// guess the daemon counts; a visible prompt may be answered empty.
    fn answer(&self) {
        let imp = self.imp();
        let open = imp
            .entries
            .visible_child()
            .is_some_and(|entry| entry.is_sensitive());
        if !open || (self.secret() && self.nothing_typed()) {
            return;
        }
        let answered = imp.handlers.borrow().answered.clone();
        answered();
    }

    /// The person went back: the back button, or Escape.
    pub fn went_back(&self) {
        let back = self.imp().handlers.borrow().back.clone();
        back();
    }

    /// The password entry.
    #[must_use]
    pub fn password_entry(&self) -> gtk::PasswordEntry {
        self.imp().password.get()
    }

    /// The entry of a visible answer.
    #[must_use]
    pub fn visible_entry(&self) -> gtk::Entry {
        self.imp().visible.get()
    }

    /// The entry shown, where one is.
    #[must_use]
    pub fn shown_entry(&self) -> Option<gtk::Widget> {
        let imp = self.imp();
        imp.entries
            .is_visible()
            .then(|| imp.entries.visible_child())
            .flatten()
    }

    /// The back button.
    #[must_use]
    pub fn back_button(&self) -> gtk::Button {
        self.imp().back.get()
    }

    /// The message line.
    #[must_use]
    pub fn message_label(&self) -> gtk::Label {
        self.imp().message.get()
    }

    /// The person's name.
    #[must_use]
    pub fn name_label(&self) -> gtk::Label {
        self.imp().name.get()
    }

    /// The spinner.
    #[must_use]
    pub fn spinner(&self) -> adw::Spinner {
        self.imp().spinner.get()
    }
}
