// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter on a headless display. Its login daemon is played two ways:
//! by the test itself on the other end of a socket pair ([`fakes::Peer`]),
//! which reads each call the greeter makes and answers it as the test says
//! -- rightly, wrongly, late, out of sequence, not at all -- and by the real
//! one, `atomos-login`'s server, on a socket of the test's own with a PAM
//! stack of the test's own ([`fakes::Daemon`]). logind is played on a
//! system bus of the run's own, configured as the machine's -- logind's
//! name, and no other, may be owned on it ([`fakes::Logind`]).
//!
//! Every path of a login is driven the way a person drives it, through the
//! window's widgets and keys: a person chosen, a password typed and
//! confirmed, a failure, a wait, PAM's notes and prompts, going back,
//! "Not listed?"; the breakers of the greeter's security claims; the top
//! bar; the window's pictures, its accessibility tree and a language; and
//! the program itself.
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

#[path = "window/breakers.rs"]
mod breakers;
#[path = "window/conversation.rs"]
mod conversation;
#[path = "window/daemon.rs"]
mod daemon_tests;
#[path = "window/fakes.rs"]
mod fakes;
#[path = "window/program.rs"]
mod program_tests;
#[path = "window/screens.rs"]
mod screens;
#[path = "window/top_bar.rs"]
mod top_bar;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Harness;
use atomos_desktop_testkit::{accessibility, picture};
use atomos_greeter::window::Window;
use atomos_testkit::bus::Configuration;
use atomos_testkit::timeout::Timeout;

fn main() -> ExitCode {
    let mut tests = Vec::new();
    tests.extend(breakers::breaker_tests());
    tests.extend(conversation::conversation_tests());
    tests.extend(daemon_tests::daemon_tests());
    tests.extend(program_tests::program_tests());
    tests.extend(screens::screen_tests());
    tests.extend(top_bar::top_bar_tests());
    Harness::new(tests)
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .system_bus(Configuration::system().owning(atomos_greeter::power::LOGIND))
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
#[track_caller]
pub(crate) fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        context.iteration(false);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the main context turned every 2 ms until it holds; the event it should wait on instead: iteration(true), its timeout a source of the remaining bound"
        )]
        std::thread::sleep(Duration::from_millis(2));
    }
    settled();
}

/// Runs the main context for `time`.
pub(crate) fn for_a_while(time: Duration) {
    let deadline = Instant::now() + time;
    let context = glib::MainContext::default();
    while Instant::now() < deadline {
        context.iteration(false);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the main context turned every 2 ms for a span; the event it should wait on instead: iteration(true), the span's end a timeout source"
        )]
        std::thread::sleep(Duration::from_millis(2));
    }
    settled();
}

/// Every widget under `root`, depth first, `root` itself first.
pub(crate) fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = vec![root.clone()];
    let mut child = root.first_child();
    while let Some(widget) = child {
        found.extend(descendants(&widget));
        child = widget.next_sibling();
    }
    found
}

/// Holds `window` to its reference picture `name` of `topic`.
#[track_caller]
pub(crate) fn pictured(window: &Window, topic: &str, name: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let drawn =
        picture::rendered(window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare(&drawn, &golden(topic, &format!("{name}.png")))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Holds `window`'s accessibility tree to its golden `name` of `topic`,
/// and every control in it named.
#[track_caller]
pub(crate) fn accessible(window: &Window, topic: &str, name: &str) {
    assert_eq!(accessibility::unnamed(window), Vec::<String>::new());
    accessibility::compare(
        &accessibility::tree(window),
        &golden(topic, &format!("{name}.txt")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}
