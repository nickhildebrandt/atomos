// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider: `org.gnome.Shell.SearchProvider2`, which the
//! shell's search asks for the Settings' pages (decision 0262; GNOME
//! Settings' `shell/cc-search-provider.c`), declared by the desktop
//! entry's `Implements=` and served at the application's own path.
//!
//! The pages are the one table of them, the model's
//! ([`atomos_system_settings_model::panel`]), found by the window's own
//! search ([`panel::found`]) over their names, descriptions and keywords
//! in the person's language: the shell has no second catalogue of the
//! Settings' pages (roadmap M22.50, amended 2026-12-25). A result is a
//! page by its word, described by its name, its description and its icon;
//! activating it is the application's own action `show-panel`, and the
//! search launched from the shell its `show-search` -- the actions
//! `org.freedesktop.Application.ActivateAction` runs (decision 0262 point
//! 5), so that the shell and a launcher open a page alike.
//!
//! The application holds itself while it answers a call, so that an
//! instance the bus started for the call does not end in the middle of
//! one; started by the bus as a `GApplication` service, it draws no window
//! until a result is activated, and ends [`IDLE`] after the last call
//! (`program::ends_idle_as_a_service`), as upstream's search
//! provider ends.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::carried;
use atomos_journal::Priority;
use atomos_journal::message::system_settings::SYSTEM_SETTINGS_PANEL_UNKNOWN;
use atomos_shell_interface::search::{
    self, Activate, Answer, Call, Initial, Launch, Owed, Subsearch,
};
use atomos_shell_model::provided::Meta;
use atomos_system_settings_model::panel::{self, ALL, Panel, Searched};

use crate::messages;

/// The provider's object: the application's own path, where its
/// `org.freedesktop.Application` is (decision 0262 point 1).
pub const OBJECT: &str = "/de/ts13/atomos/SystemSettings";

/// The application's action that shows a page, by its word.
pub const SHOW_PANEL: &str = "show-panel";

/// The application's action that shows the window searching a text.
pub const SHOW_SEARCH: &str = "show-search";

/// How long an instance the bus started as a service runs after the last
/// call: upstream's search provider's minute (GNOME Settings 51's
/// `search-provider/control-center-search-provider.c`, line 34).
pub const IDLE: Duration = Duration::from_mins(1);

/// Serves the search provider on `connection`, `application`'s; none
/// where the application is on no bus, as a test's may be, and none where
/// it could not be served, which the journal says.
#[must_use]
pub fn registered(
    connection: Option<&gio::DBusConnection>,
    application: &adw::Application,
) -> Option<carried::Served> {
    register(connection?, application)
        .inspect_err(|error| {
            atomos_journal::desktop::search_provider_not_served(
                &mut atomos_journal::Process,
                format_args!(
                    "the search provider could not be served: {}",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
        })
        .ok()
}

/// Serves the search provider at [`OBJECT`] on `connection`: each call
/// read by the interface's one description and answered at once, by
/// atomos-dbus's messages GDBus carries ([`carried`]).
///
/// # Errors
///
/// [`carried::Error`], where the object is served already.
pub fn register(
    connection: &gio::DBusConnection,
    application: &adw::Application,
) -> Result<carried::Served, carried::Error> {
    let (application, sending) = (application.clone(), connection.clone());
    let provider = search::Provider::new(move |call, owed: Owed| {
        let _held = application.hold();
        let answer = answered(&application, call);
        // Nothing is sent where no answer is owed (the call expected none).
        let owed = owed.answered(Ok(answer)).ok().flatten();
        let _ = owed.map(|message| carried::send(&sending, &message));
    });
    carried::serve(
        connection,
        OBJECT,
        Rc::new(search::object()?),
        Rc::new(RefCell::new(provider)),
    )
}

/// The answer to `call`.
fn answered(application: &adw::Application, call: Call) -> Answer {
    match call {
        Call::Initial(Initial { terms }) => {
            Answer::Results(words(&panel::found(&searched(), &terms)))
        }
        Call::Subsearch(Subsearch { previous, terms }) => {
            Answer::Results(words(&panel::narrowed(&searched(), &previous, &terms)))
        }
        Call::Metas(search::Metas { identifiers }) => {
            Answer::Metas(identifiers.into_iter().map(meta).collect())
        }
        Call::Activate(Activate { identifier, .. }) => {
            application.activate_action(SHOW_PANEL, Some(&identifier.to_variant()));
            Answer::Done
        }
        Call::Launch(Launch { terms, .. }) => {
            application.activate_action(SHOW_SEARCH, Some(&terms.join(" ").to_variant()));
            Answer::Done
        }
    }
}

/// Every page's texts in the person's language, as the window's search
/// reads them.
#[must_use]
pub fn searched() -> Vec<Searched> {
    ALL.into_iter()
        .map(|panel| Searched {
            panel,
            title: messages::translated(panel.title()),
            description: messages::translated(panel.description()),
            keywords: messages::translated(panel.keywords()),
        })
        .collect()
}

/// The words of `panels`, the results' identifiers.
fn words(panels: &[Panel]) -> Vec<String> {
    panels.iter().map(|panel| panel.word().to_owned()).collect()
}

/// The description of the result `word`: the page's name, its description
/// and its icon. The shell takes a description for every identifier it
/// asks for or none at all, so a word that names no page is named by
/// itself.
#[must_use]
pub fn meta(word: String) -> Meta {
    match Panel::named(&word) {
        Some(panel) => Meta {
            name: messages::translated(panel.title()),
            description: Some(messages::translated(panel.description())),
            icon: Some(panel.icon().to_owned()),
            id: word,
        },
        None => Meta {
            name: word.clone(),
            id: word,
            description: None,
            icon: None,
        },
    }
}

/// What `show-panel` does with its `word`: the page it names, or, for a
/// word that names none -- a result of an older search, or a caller's
/// mistake -- none, said to the journal.
#[must_use]
pub fn panel_of(word: &str) -> Option<Panel> {
    let panel = Panel::named(word);
    if panel.is_none() {
        atomos_journal::say(
            Priority::Notice,
            &SYSTEM_SETTINGS_PANEL_UNKNOWN,
            format_args!("{SHOW_PANEL} names no page: {word:?}"),
        );
    }
    panel
}
