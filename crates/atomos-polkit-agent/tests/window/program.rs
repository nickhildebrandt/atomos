// SPDX-License-Identifier: GPL-3.0-or-later

//! The program: served on a world of the test's own until it is ended, its
//! exit codes where it has nothing to serve, the end a signal asks for,
//! and the built program on the machine, where the test's process is in no
//! desktop session.

use std::cell::Cell;
use std::process::ExitCode;
use std::rc::Rc;

use atomos_desktop_testkit::harness::Test;
use atomos_journal::message::desktop::APP_TOOLKIT_NOT_STARTED;
use atomos_journal::message::polkit_agent::{
    POLKIT_AGENT_ENDED, POLKIT_AGENT_NOT_UNREGISTERED, POLKIT_AGENT_REGISTERED,
};
use atomos_polkit_agent::agent::Settings;
use atomos_polkit_agent::program;
use atomos_testkit::run::Run;

use crate::fakes::{self, Helper, Polkitd, Said, Script, World, uid};
use crate::{drained, until};

pub(crate) fn program_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_program_serves_its_session_until_it_is_ended",
            the_program_serves_its_session_until_it_is_ended,
        ),
        Test::new(
            "the_program_ends_unavailable_without_a_session_a_bus_or_polkitd",
            the_program_ends_unavailable_without_a_session_a_bus_or_polkitd,
        ),
        Test::new(
            "a_polkitd_that_comes_back_refusing_ends_the_program",
            a_polkitd_that_comes_back_refusing_ends_the_program,
        ),
        Test::new("the_end_is_asked_by_a_signal", the_end_is_asked_by_a_signal),
        Test::new(
            "the_built_program_without_a_session_or_a_display_ends_saying_why",
            the_built_program_without_a_session_or_a_display_ends_saying_why,
        ),
        Test::new(
            "the_machine_s_settings_are_polkit_s_own",
            the_machine_s_settings_are_polkit_s_own,
        ),
        Test::new(
            "the_messages_locale_is_the_one_resolver_s",
            the_messages_locale_is_the_one_resolver_s,
        ),
    ]
}

/// The settings of `world`, its journal kept by `said`.
fn settings(world: &World, said: &Said) -> Settings {
    Settings {
        authority: fakes::PERSON.to_owned(),
        helper: world.socket(),
        places: world.places(),
        accounts: world.accounts(),
        locale: "C".to_owned(),
        journal: said.journal(),
    }
}

/// The program served on `world` with `settings`, on the system bus,
/// until `until`.
fn served(settings: Settings, until: impl std::future::Future<Output = ()> + 'static) -> ExitCode {
    program::serve(
        settings,
        uid(),
        std::process::id(),
        async { Ok(fakes::connection()) },
        until,
    )
}

fn the_program_serves_its_session_until_it_is_ended() {
    let world = World::new();
    let _helper = Helper::start(&world.socket(), Script::Waiting);
    let polkitd = Polkitd::start();
    let said = Said::default();
    let code = served(settings(&world, &said), async {});
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(polkitd.registered.borrow().len(), 1);
    assert_eq!(polkitd.unregistered.borrow().len(), 1);
    assert!(
        said.of(&POLKIT_AGENT_REGISTERED)
            .iter()
            .any(|text| text.contains(&format!(" session {} ", fakes::SESSION))),
        "{:?}",
        said.all()
    );
    // polkitd refusing the unregistration at the end: said, and no failure.
    let refusing = polkitd.refusing.clone();
    let code = served(settings(&world, &said), async move { refusing.set(true) });
    polkitd.refusing.set(false);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(
        !said.of(&POLKIT_AGENT_NOT_UNREGISTERED).is_empty(),
        "{:?}",
        said.all()
    );
}

fn the_program_ends_unavailable_without_a_session_a_bus_or_polkitd() {
    let world = World::new();
    let said = Said::default();
    let unavailable = ExitCode::from(program::UNAVAILABLE);
    // No session: a world whose records list another process.
    let elsewhere = program::serve(
        settings(&world, &said),
        uid(),
        std::process::id() + 1,
        async { Ok(fakes::connection()) },
        async {},
    );
    assert_eq!(elsewhere, unavailable);
    // No bus.
    let unbussed = program::serve(
        settings(&world, &said),
        uid(),
        std::process::id(),
        async { Err(glib::Error::new(gio::IOErrorEnum::NotFound, "no bus here")) },
        async {},
    );
    assert_eq!(unbussed, unavailable);
    // polkitd refusing the registration.
    let polkitd = Polkitd::start();
    polkitd.refusing.set(true);
    let refused = served(settings(&world, &said), async {});
    assert_eq!(refused, unavailable);
    // Each end said as the agent's, with its cause.
    let ended = said.of(&POLKIT_AGENT_ENDED);
    for expected in [
        "the agent is in no open desktop session",
        "the system bus cannot be reached: G_IO_ERROR_NOT_FOUND (its text withheld)",
        "polkitd did not take the agent's registration",
    ] {
        assert!(
            ended.iter().any(|text| text.contains(expected)),
            "{expected}: {ended:?}"
        );
    }
    // GLib's text is withheld (REQ-SEC-250).
    assert!(
        ended.iter().all(|text| !text.contains("no bus here")),
        "{ended:?}"
    );
}

fn a_polkitd_that_comes_back_refusing_ends_the_program() {
    let world = World::new();
    let _helper = Helper::start(&world.socket(), Script::Waiting);
    let polkitd = Polkitd::start();
    let said = Said::default();
    // Once the program serves: polkitd restarts, and refuses the agent.
    let code = served(settings(&world, &said), async move {
        polkitd.release();
        let refusing = Polkitd::start();
        refusing.refusing.set(true);
        // Held while the program serves.
        std::future::pending::<()>().await;
    });
    assert_eq!(code, ExitCode::from(program::UNAVAILABLE));
    assert!(
        said.of(&POLKIT_AGENT_ENDED)
            .iter()
            .any(|text| text.contains("polkitd did not take the agent's registration")),
        "{:?}",
        said.all()
    );
}

fn the_end_is_asked_by_a_signal() {
    for signal in ["TERM", "INT"] {
        let ended = Rc::new(Cell::new(false));
        let kept = ended.clone();
        let waiting = program::ended_by_signal();
        glib::MainContext::default().spawn_local(async move {
            waiting.await;
            kept.set(true);
        });
        // Waited for, so that GLib holds the signals before one is sent.
        drained();
        let output = Run::new("kill")
            .args(["-s", signal, &std::process::id().to_string()])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(output.status.success(), "kill -s {signal}");
        until(&format!("SIG{signal} ends the agent"), || ended.get());
    }
}

fn the_built_program_without_a_session_or_a_display_ends_saying_why() {
    // The test's process is in no desktop session of the machine's.
    let output = Run::new(env!("CARGO_BIN_EXE_atomos-polkit-agent"))
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(i32::from(program::UNAVAILABLE)),
        "{said}"
    );
    // Said on the stream as a stream shows an entry of the catalogue.
    assert!(
        said.contains(&format!("<3>[{}] ", POLKIT_AGENT_ENDED.name)),
        "{said}"
    );
    // No display to show a dialog on.
    let output = Run::new(env!("CARGO_BIN_EXE_atomos-polkit-agent"))
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .env_remove("DISPLAY")
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(i32::from(program::SOFTWARE)),
        "{said}"
    );
    assert!(
        said.contains(&format!("<2>[{}] ", APP_TOOLKIT_NOT_STARTED.name)),
        "{said}"
    );
}

fn the_machine_s_settings_are_polkit_s_own() {
    let machine = program::machine();
    assert_eq!(machine.authority, "polkitd");
    assert_eq!(
        machine.helper,
        std::path::Path::new("/run/polkit/agent-helper.socket")
    );
    assert_eq!(machine.accounts, std::path::Path::new("/etc/passwd"));
    assert_eq!(machine.places.processes, std::path::Path::new("/proc"));
    let variables = |set: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            set.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    };
    assert_eq!(program::locale(variables(&[])), "C");
    assert_eq!(
        program::locale(variables(&[("LANG", "de_DE.UTF-8"), ("LC_MESSAGES", "")])),
        "de_DE.UTF-8"
    );
    assert_eq!(
        program::locale(variables(&[
            ("LANG", "de_DE.UTF-8"),
            ("LC_ALL", "fr_FR.UTF-8")
        ])),
        "fr_FR.UTF-8"
    );
}

/// The agent's locale is the messages' by the desktop's one resolver
/// (decision 0331): in each of the 81 environments of `LC_ALL`, `LC_CTYPE`,
/// `LC_MESSAGES` and `LANG` unset, empty or set, each set apart from the
/// others, it answers what `atomos_textdomain::locale_of` answers for the
/// messages, `C` where that is none, and `LC_CTYPE` never counts.
fn the_messages_locale_is_the_one_resolver_s() {
    use atomos_textdomain::{Category, locale_of};
    const STATES: [Option<&str>; 3] = [None, Some(""), Some("set")];
    let named = |state: Option<&str>, value: &'static str| {
        state.map(|state| if state.is_empty() { "" } else { value })
    };
    for all in STATES {
        for characters in STATES {
            for messages in STATES {
                for lang in STATES {
                    let set: Vec<(&'static str, &'static str)> = [
                        ("LC_ALL", named(all, "fr_FR.UTF-8")),
                        ("LC_CTYPE", named(characters, "el_GR.UTF-8")),
                        ("LC_MESSAGES", named(messages, "pt_BR.UTF-8")),
                        ("LANG", named(lang, "de_DE.UTF-8")),
                    ]
                    .into_iter()
                    .filter_map(|(name, value)| value.map(|value| (name, value)))
                    .collect();
                    let variables = |set: Vec<(&'static str, &'static str)>| {
                        move |name: &str| {
                            set.iter()
                                .find(|(key, _)| *key == name)
                                .map(|(_, value)| (*value).to_owned())
                        }
                    };
                    let expected = [
                        (all, "fr_FR.UTF-8"),
                        (messages, "pt_BR.UTF-8"),
                        (lang, "de_DE.UTF-8"),
                    ]
                    .into_iter()
                    .find(|(state, _)| state.is_some_and(|state| !state.is_empty()))
                    .map(|(_, value)| value.to_owned());
                    let case = format!(
                        "LC_ALL {all:?}, LC_CTYPE {characters:?}, LC_MESSAGES {messages:?}, \
                         LANG {lang:?}"
                    );
                    assert_eq!(
                        locale_of(Category::Messages, variables(set.clone())),
                        expected,
                        "{case}"
                    );
                    assert_eq!(
                        program::locale(variables(set)),
                        expected.unwrap_or_else(|| "C".to_owned()),
                        "{case}"
                    );
                }
            }
        }
    }
}
