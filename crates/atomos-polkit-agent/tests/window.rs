// SPDX-License-Identifier: GPL-3.0-or-later

//! The polkit agent on a headless display: registered on a system bus of
//! the run's own, configured as the machine's -- polkitd's name, and no
//! other, may be owned on it -- with polkitd played on it, polkit's helper played on a socket of the
//! test's own, and its session and the processes' groups in a directory of
//! the test's own ([`fakes`]). Every path of a request is driven the way a
//! person drives it, through the dialog's widgets: authenticated, failed and
//! tried again, dismissed, withdrawn, the helper unreachable or speaking
//! nonsense, another identity chosen; the breakers of the agent's security
//! claims; the dialog's pictures, its accessibility tree and a language;
//! and the program itself.
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

#[path = "window/agent.rs"]
mod agent_tests;
#[path = "window/breakers.rs"]
mod breakers;
#[path = "window/dialog.rs"]
mod dialog_tests;
#[path = "window/fakes.rs"]
mod fakes;
#[path = "window/program.rs"]
mod program_tests;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Harness;
use atomos_desktop_testkit::{accessibility, picture};
use atomos_polkit_agent::agent::{Agent, Settings};
use atomos_polkit_agent::authentication::Authentication;
use atomos_polkit_agent::dialog::Dialog;
use atomos_polkit_agent::interface;
use atomos_polkit_agent::session::Session;
use atomos_testkit::bus::Configuration;
use atomos_testkit::timeout::Timeout;

use fakes::{Helper, Polkitd, Said, Script, World};

fn main() -> ExitCode {
    let mut tests = Vec::new();
    tests.extend(agent_tests::agent_tests());
    tests.extend(breakers::breaker_tests());
    tests.extend(dialog_tests::dialog_tests());
    tests.extend(program_tests::program_tests());
    Harness::new(tests)
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        // Watched as well: the breakers read what the agent sent.
        .system_bus(
            Configuration::system()
                .owning(interface::AUTHORITY)
                .monitored(),
        )
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A golden of this target's.
pub(crate) fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}

/// Runs the main context until nothing is pending.
pub(crate) fn settled() {
    let context = glib::MainContext::default();
    while context.iteration(false) {}
}

/// Runs the main context until `done`, an answer's timeout at most.
pub(crate) fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        context.iteration(false);
        std::thread::sleep(Duration::from_millis(2));
    }
    settled();
}

/// Waits for `future` on the main context, an answer's timeout at most.
pub(crate) fn waited<T: 'static>(
    what: &str,
    future: impl std::future::Future<Output = T> + 'static,
) -> T {
    let result = std::rc::Rc::new(std::cell::RefCell::new(None));
    let kept = result.clone();
    glib::MainContext::default().spawn_local(async move {
        let value = future.await;
        kept.replace(Some(value));
    });
    until(what, || result.borrow().is_some());
    result.take().unwrap_or_else(|| panic!("{what}: no result"))
}

/// The agent, polkitd and the helper, on a world of the test's own.
pub(crate) struct Rig {
    pub(crate) world: World,
    pub(crate) polkitd: Polkitd,
    pub(crate) helper: Helper,
    pub(crate) agent: Agent,
    /// The agent's name on the bus.
    pub(crate) name: String,
    pub(crate) said: Said,
    connection: gio::DBusConnection,
    settings: Settings,
}

impl Rig {
    /// An agent registered, its helper speaking as `script`.
    pub(crate) fn new(script: Script) -> Self {
        Self::with(script, fakes::PERSON)
    }

    /// An agent registered, its helper speaking as `script`, which takes
    /// polkitd's account to be `authority`.
    pub(crate) fn with(script: Script, authority: &str) -> Self {
        let world = World::new();
        let helper = Helper::start(&world.socket(), script);
        let polkitd = Polkitd::start();
        let said = Said::default();
        let settings = Settings {
            authority: authority.to_owned(),
            helper: world.socket(),
            places: world.places(),
            accounts: world.accounts(),
            locale: "de_DE.UTF-8".to_owned(),
            journal: said.journal(),
        };
        let session = Session::of(&settings.places, fakes::uid(), std::process::id())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let connection = fakes::connection();
        let name = connection
            .unique_name()
            .map_or_else(String::new, |name| name.to_string());
        let agent = Agent::new(connection.clone(), session, settings.clone());
        let registering = agent.clone();
        waited("the agent registers", async move {
            registering.register().await
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Self {
            world,
            polkitd,
            helper,
            agent,
            name,
            said,
            connection,
            settings,
        }
    }

    /// The agent's connection to the bus.
    pub(crate) fn agent_connection(&self) -> gio::DBusConnection {
        self.connection.clone()
    }

    /// The agent's settings.
    pub(crate) fn settings(&self) -> Settings {
        self.settings.clone()
    }

    /// The authentication shown, once there is one.
    pub(crate) fn shown(&self) -> Authentication {
        until("a dialog is shown", || self.agent.shown().is_some());
        self.agent
            .shown()
            .unwrap_or_else(|| panic!("a dialog is shown"))
    }

    /// The dialog shown, once the helper asks in it.
    pub(crate) fn asked(&self) -> Dialog {
        let dialog = self.shown().dialog();
        until("the helper asks", || {
            dialog.entry().is_visible() && dialog.entry().is_sensitive()
        });
        dialog
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let agent = self.agent.clone();
        let _ = waited(
            "the agent unregisters",
            async move { agent.unregister().await },
        );
    }
}

/// Types `text` into the dialog's entry and presses Authenticate.
pub(crate) fn answer(dialog: &Dialog, text: &str) {
    dialog.entry().set_text(text);
    dialog.authenticate_button().emit_clicked();
}

/// What `answer` holds once it is answered.
pub(crate) fn answered(what: &str, answer: &fakes::Answer) -> Result<(), String> {
    until(what, || answer.borrow().is_some());
    answer
        .borrow()
        .clone()
        .unwrap_or_else(|| panic!("{what}: no answer"))
}

/// The window the dialog is shown in.
pub(crate) fn window(dialog: &Dialog) -> gtk::Window {
    dialog
        .root()
        .and_downcast::<gtk::Window>()
        .unwrap_or_else(|| panic!("the dialog is shown in a window of its own"))
}

/// Holds the dialog's window to its reference picture `name` of `topic`.
pub(crate) fn pictured(dialog: &Dialog, topic: &str, name: &str) {
    let window = window(dialog);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let drawn =
        picture::rendered(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare(&drawn, &golden(topic, &format!("{name}.png")))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Holds the dialog's accessibility tree to its golden `name` of `topic`,
/// and every control in it named.
pub(crate) fn accessible(dialog: &Dialog, topic: &str, name: &str) {
    let window = window(dialog);
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    accessibility::compare(
        &accessibility::tree(&window),
        &golden(topic, &format!("{name}.txt")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}
