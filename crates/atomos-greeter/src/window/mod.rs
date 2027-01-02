// SPDX-License-Identifier: GPL-3.0-or-later

//! The login screen's window: gnome-shell's `LoginDialog`
//! (`js/gdm/loginDialog.js`, 48.7) and the top bar it shows in gdm mode,
//! on GTK 4 and libadwaita.
//!
//! - **The top bar**: the clock in its middle ([`crate::clock`]); at its
//!   end the power menu, its items offered where logind lets the greeter's
//!   session act ([`crate::power`]).
//! - **The list of people**: each person's avatar and name, chosen by a
//!   click or by the keys alone, and "Not listed?" below it.
//! - **The prompt** ([`Prompt`]).
//!
//! **Suspended.** The compositor tells the window it is suspended once
//! nobody has seen it for a while -- the screen dark, the session away
//! (xdg-shell's `suspended`, a GTK window's `suspended` property) --
//! and the window tells the greeter ([`Handlers::suspended`]). Told it is
//! not, it draws itself anew: atomos's compositor shows the greeter's
//! window again only as it draws after its return, never its picture from
//! before (`atomos-compositor`'s `desktop::occlusion`).
//!
//! The pages cross-fade, the desktop's one motion for one view's state for
//! another (decision 0257; `atomos_desktop_kit::motion::content`), where
//! gnome-shell faded the list out and the prompt in. Escape goes back, as
//! the back button does.
//!
//! **Departures.** gnome-shell's accessibility menu is not carried:
//! nothing for blind, deaf or otherwise disabled people is built (the
//! owner, 2026-12-26, D-20261226-1638). The suspend item is not offered:
//! the row asks for restart and power off.
//!
//! The window decides nothing: the greeter tells it what to show, and it
//! tells the greeter what the person did through its [`Handlers`].

mod imp;

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::label;
use atomos_gettext::Message;
use atomos_greeter_model::conversation::{Page, Screen};
use atomos_greeter_model::people::Person;
use atomos_greeter_model::text;
use atomos_journal::Priority;
use atomos_journal::message::greeter::GREETER_POWER_ACTION_REFUSED;
use atomos_login_client::prompt::Prompt;

use crate::clock::{self, Now};
use crate::messages::{self, translated, worded};
use crate::power::{self, Act};

glib::wrapper! {
    /// The login screen's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::Window, gtk::Window, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native,
            gtk::Root, gtk::ShortcutManager;
}

/// What the window tells the greeter: nothing, until it is connected.
pub struct Handlers {
    /// The person chose a person of the list, by index.
    pub chose: Rc<dyn Fn(usize)>,
    /// The person asked to name an account.
    pub not_listed: Rc<dyn Fn()>,
    /// The compositor told the window it is suspended: nobody sees it.
    pub suspended: Rc<dyn Fn()>,
    /// logind refused what the person confirmed of the power menu: what
    /// the message line is to say.
    pub power_refused: Rc<dyn Fn(Message)>,
}

impl Default for Handlers {
    fn default() -> Self {
        Self {
            chose: Rc::new(drop::<usize>),
            not_listed: Rc::new(|| ()),
            suspended: Rc::new(|| ()),
            power_refused: Rc::new(drop::<Message>),
        }
    }
}

impl std::fmt::Debug for Handlers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Handlers")
    }
}

/// Where the greeter says what happened, each entry a message of its
/// catalogue's (`atomos_journal::message::greeter`): the process's journal
/// on a machine, a test's `atomos_journal::Recording` in a test.
pub type Journal = Rc<RefCell<dyn atomos_journal::Journal>>;

/// The window's action group's name.
pub const GROUP: &str = "greeter";

/// The key that goes back, as the back button does: `greeter.back`.
pub const BACK_KEY: &str = "Escape";

impl Default for Window {
    fn default() -> Self {
        Self::new()
    }
}

impl Window {
    /// A window that shows nothing yet but its top bar.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Hands what the person does to `handlers`.
    pub fn connect(&self, handlers: Handlers) {
        self.imp().handlers.replace(handlers);
    }

    /// The signals of its parts heard, its fixed texts set, its actions and
    /// menus made.
    fn connected(&self) {
        let imp = self.imp();
        self.set_title(Some(&translated(text::LOGIN_WINDOW)));
        // The clock's minute lays the window out again: the list of people
        // shows its scrollbar only for a person's motion, as an app's does
        // (R22.11).
        atomos_desktop_kit::pointer::synthetic_motion_stopped(self);
        atomos_desktop_kit::motion::content(&imp.pages);
        label::set_button(&*imp.not_listed, messages::NOT_LISTED, translated);
        imp.not_listed.connect_clicked(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| {
                let not_listed = window.imp().handlers.borrow().not_listed.clone();
                not_listed();
            }
        ));
        imp.people.connect_row_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, row| {
                let chose = window.imp().handlers.borrow().chose.clone();
                chose(usize::try_from(row.index()).unwrap_or(usize::MAX));
            }
        ));
        self.menus();
        let escape = gtk::ShortcutController::new();
        escape.set_scope(gtk::ShortcutScope::Global);
        escape.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string(BACK_KEY),
            Some(gtk::NamedAction::new(&format!("{GROUP}.back"))),
        ));
        self.add_controller(escape);
        self.connect_suspended_notify(Self::suspension_changed);
    }

    /// The window's suspension changed (GTK's `suspended`, the toplevel's
    /// state as the compositor tells it): suspended, the greeter is told;
    /// no longer, the window draws itself anew, by which the compositor
    /// shows it again.
    fn suspension_changed(&self) {
        if self.is_suspended() {
            let suspended = self.imp().handlers.borrow().suspended.clone();
            suspended();
        } else {
            self.queue_draw();
        }
    }

    /// The power menu, and the window's actions: the power items closed
    /// until logind is asked ([`Window::offer_power`]).
    fn menus(&self) {
        let imp = self.imp();
        let actions = gio::SimpleActionGroup::new();
        let back = gio::SimpleAction::new("back", None);
        back.connect_activate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, _| window.imp().prompt.went_back()
        ));
        actions.add_action(&back);
        for act in Act::ALL {
            let action = gio::SimpleAction::new(act.action(), None);
            action.set_enabled(false);
            actions.add_action(&action);
            imp.acts.borrow_mut().push((act, action));
        }
        self.insert_action_group(GROUP, Some(&actions));
        let power = gio::Menu::new();
        for act in Act::ALL {
            label::append_entry(
                &power,
                act.item(),
                &format!("{GROUP}.{}", act.action()),
                translated,
            );
        }
        imp.power.set_menu_model(Some(&power));
        let name = translated(text::POWER_MENU);
        imp.power.set_tooltip_text(Some(&name));
        imp.power
            .update_property(&[gtk::accessible::Property::Label(&name)]);
        atomos_desktop_kit::accessible::name_toggle(&imp.power);
    }

    /// The power menu's items offered where logind on `bus` lets the
    /// greeter's session act, each confirmed before it is asked; a refusal
    /// said to `journal`, and on the screen by the greeter's message line
    /// ([`Handlers::power_refused`]).
    pub fn offer_power(&self, bus: &gio::DBusConnection, journal: &Journal) {
        for (act, action) in self.imp().acts.borrow().iter().cloned() {
            action.connect_activate(glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                bus,
                #[strong]
                journal,
                move |_, _| window.confirm(act, &bus, &journal)
            ));
            glib::MainContext::default().spawn_local(glib::clone!(
                #[strong]
                bus,
                async move {
                    action.set_enabled(power::offered(&bus, act).await);
                }
            ));
        }
    }

    /// `act` confirmed by the person, then asked of logind; a refusal said
    /// to `journal` and given to the greeter for its message line.
    fn confirm(&self, act: Act, bus: &gio::DBusConnection, journal: &Journal) {
        let dialog = adw::AlertDialog::new(Some(&translated(act.title())), None);
        label::add_responses(
            &dialog,
            &[("cancel", messages::CANCEL), ("confirm", act.button())],
            translated,
        );
        dialog.set_response_appearance("confirm", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.connect_response(
            Some("confirm"),
            glib::clone!(
                #[strong]
                bus,
                #[strong]
                journal,
                #[weak(rename_to = window)]
                self,
                move |_, _| {
                    glib::MainContext::default().spawn_local(glib::clone!(
                        #[strong]
                        bus,
                        #[strong]
                        journal,
                        #[weak]
                        window,
                        async move {
                            if let Err(error) = power::done(&bus, act).await {
                                let refused = window.imp().handlers.borrow().power_refused.clone();
                                refused(act.refused());
                                journal.borrow_mut().say(
                                    Priority::Error,
                                    &GREETER_POWER_ACTION_REFUSED,
                                    format_args!(
                                        "logind did not {}: {}",
                                        act.action(),
                                        atomos_desktop_kit::journal::said(&error)
                                    ),
                                );
                            }
                        }
                    ));
                }
            ),
        );
        dialog.present(Some(self));
    }

    /// The clock follows `now`.
    pub fn follow_clock(&self, now: Now) {
        clock::follow(&self.imp().clock, now);
    }

    /// The list's people: each a row of the avatar and the name.
    pub fn set_people(&self, people: &[Person]) {
        let list = &self.imp().people;
        list.remove_all();
        for person in people {
            let shown = person.to_string();
            let avatar = adw::Avatar::new(64, Some(&shown), true);
            avatar.add_css_class("user-icon");
            let name = gtk::Label::new(Some(&shown));
            name.set_ellipsize(gtk::pango::EllipsizeMode::End);
            name.set_xalign(0.0);
            name.add_css_class("user-widget-label");
            let content = gtk::Box::new(gtk::Orientation::Horizontal, 18);
            content.append(&avatar);
            content.append(&name);
            let row = gtk::ListBoxRow::new();
            row.set_child(Some(&content));
            row.add_css_class("login-dialog-user-list-item");
            row.update_property(&[gtk::accessible::Property::Label(&shown)]);
            list.append(&row);
        }
    }

    /// Shows `screen`: its page, the list open or closed, the prompt.
    pub fn show(&self, screen: &Screen) {
        let imp = self.imp();
        imp.prompt.show(screen, &worded);
        imp.people.set_sensitive(screen.people_open);
        imp.not_listed.set_visible(screen.page == Page::People);
        imp.not_listed.set_sensitive(screen.people_open);
        // The message line of the list's page, where the prompt's is not
        // shown: a refusal of the power menu's, said once to a screen
        // reader as the prompt's line is.
        let line = screen
            .line
            .as_ref()
            .filter(|_| screen.page == Page::People)
            .map(|line| (line.warning, worded(&line.text)));
        let said = line.as_ref().map_or("", |(_, text)| text.as_str());
        let told = said != imp.people_line.label() && !said.is_empty();
        imp.people_line.set_label(said);
        imp.people_line.set_visible(!said.is_empty());
        if told {
            imp.people_line
                .announce(said, gtk::AccessibleAnnouncementPriority::High);
        }
        if line.is_some_and(|(warning, _)| warning) {
            imp.people_line
                .add_css_class("login-dialog-message-warning");
        } else {
            imp.people_line
                .remove_css_class("login-dialog-message-warning");
        }
        let page = match screen.page {
            Page::Loading => "loading",
            Page::People => "people",
            Page::Prompt => "prompt",
        };
        imp.pages.set_visible_child_name(page);
        // The list takes the keys, as gnome-shell's list takes the focus.
        if screen.page == Page::People && screen.people_open {
            imp.people.row_at_index(0).inspect(|first| {
                first.grab_focus();
            });
        }
    }

    /// The prompt.
    #[must_use]
    pub fn prompt(&self) -> Prompt {
        self.imp().prompt.get()
    }

    /// The list of people.
    #[must_use]
    pub fn people_list(&self) -> gtk::ListBox {
        self.imp().people.get()
    }

    /// "Not listed?".
    #[must_use]
    pub fn not_listed_button(&self) -> gtk::Button {
        self.imp().not_listed.get()
    }

    /// The message line of the list's page.
    #[must_use]
    pub fn people_line(&self) -> gtk::Label {
        self.imp().people_line.get()
    }

    /// The name of the page shown.
    #[must_use]
    pub fn page(&self) -> Option<glib::GString> {
        self.imp().pages.visible_child_name()
    }

    /// The top bar's clock.
    #[must_use]
    pub fn clock_label(&self) -> gtk::Label {
        self.imp().clock.get()
    }

    /// Whether the power menu offers `act`.
    #[must_use]
    pub fn offers(&self, act: Act) -> bool {
        self.imp()
            .acts
            .borrow()
            .iter()
            .any(|(offered, action)| *offered == act && action.is_enabled())
    }
}
