// SPDX-License-Identifier: Apache-2.0

//! The command line of a machine whose language is German: English in every
//! session, its messages and its formats (decision 0413 point 6;
//! D-20261227-1936-3, D-20261229-2100-4; roadmap M3.402) -- a person's SSH
//! login and root's, and `run0`'s session, root's and a person's -- while
//! its services keep the machine's language (Q-055, Q-519).

use std::path::Path;

use atomos_config::expectations::{Breaker, command_line_broken};
use atomos_qemu::machine;
use atomos_testkit::qemu::workspace;

use crate::acceptance::command_line::{ASKED, GERMAN, as_one_word, english};
use crate::acceptance::login::{
    Anew, a_machine_of_its_project_to_log_in_to, greeted, logged_in_anew, logged_in_as,
};
use crate::common::fixtures::edited;

/// What each command-line session answers [`ASKED`], by its name: a
/// person's SSH login and root's, by `key` and `root`, through `port`, and
/// `run0`'s session, root's own and as `ada`, asked by root. Where `anew`,
/// once a breaker has written its file, the person's login alone, on a
/// connection of its own: a login's environment is read once, as its
/// connection's session opens, so a connection kept from before answers as
/// the file stood then; and root's login, the same PAM stack's, is not
/// asked again, as each connection more spends the firewall's ceiling of
/// five at once and thirty a minute, past which it is reset.
fn every_session(port: u16, key: &Path, root: &Path, anew: bool) -> Vec<(&'static str, String)> {
    let checked = |user: &str, script: &str, (ran, said): (bool, String)| {
        assert!(ran, "{user}: {script}: {said}");
        said
    };
    let logged_in = |user: &str, key: &Path| {
        let said = if anew {
            logged_in_anew(user, port, key, ASKED, Anew::Session)
        } else {
            logged_in_as(user, port, key, ASKED)
        };
        checked(user, ASKED, said)
    };
    let mut sessions = vec![("ada's login", logged_in("ada", key))];
    if !anew {
        sessions.push(("root's login", logged_in("root", root)));
    }
    let asked = |user: &str, key: &Path, script: &str| {
        checked(user, script, logged_in_as(user, port, key, script))
    };
    sessions.extend([
        (
            "root's run0",
            asked(
                "root",
                root,
                &format!("run0 bash -c {}", as_one_word(ASKED)),
            ),
        ),
        (
            "ada's run0, as root asks it",
            asked(
                "root",
                root,
                &format!("run0 --user=ada bash -c {}", as_one_word(ASKED)),
            ),
        ),
    ]);
    sessions
}

/// What `breaker` breaks, or where `mending` what it mends, run by root
/// through `port` with `root`'s key.
fn run_as_root(port: u16, root: &Path, breaker: &Breaker, mending: bool) {
    let Breaker::Commands { breaks, mends, .. } = breaker else {
        panic!("the command line's breaker is the module's commands: {breaker:?}");
    };
    let script = if mending { mends } else { breaks };
    let (ran, said) = logged_in_as("root", port, root, script);
    assert!(ran, "{script}: {said}");
}

/// Verifies: REQ-CLI-297. Technique: scenario, fault-injection. Oracle: observation.
#[test]
fn every_command_line_session_of_a_german_machine_speaks_english() {
    // Roadmap M3.402 (decision 0413 point 6; clarity round 39's T39-9, the
    // case A39-5 saw): the bounded machine with `locale: de_DE.UTF-8`, its
    // locale compiled and its catalogues kept. Every session answers in
    // English, a person's and root's: an SSH login and a run0 session, the
    // environment `LANG=C.UTF-8` and nothing else, a foreign program's error,
    // a number and a date -- and bash's own last word on a terminal,
    // `logout`. Each claim's breaker, run by root, puts the machine's
    // language back into the one file every such session's last PAM line
    // reads -- into `LC_MESSAGES`, or `LC_TIME` and `LC_NUMERIC` -- and a
    // login made then answers in German there; mended, in English again.
    // The machine's own services keep German: the service manager's
    // environment, which every service is started from.
    let at = workspace();
    let (_machine, port, key) =
        a_machine_of_its_project_to_log_in_to(&at, machine::mebibytes(1024), |project| {
            let file = project.join("bounded.atomos.yaml");
            let text = std::fs::read_to_string(&file).expect("the machine's file");
            let text = edited(&text, "locale: C.UTF-8 ", &format!("locale: {GERMAN} "));
            std::fs::write(&file, text).expect("written");
        });
    let root = at.join("keys/ssh-root");
    let english = english();
    for (session, said) in every_session(port, &key, &root, false) {
        println!("{session}:\n{said}");
        assert_eq!(said, english, "{session} did not answer in English");
    }
    // A login on a terminal: bash's own word as it ends the login, after
    // the last command, in English. Its prompt names the machine.
    for (user, key) in [("ada", key.as_path()), ("root", root.as_path())] {
        let shown = greeted(user, port, key, "@bounded:~");
        assert!(
            shown.lines().any(|line| line.trim_end() == "logout"),
            "{user}'s login on a terminal did not end with bash's English word:\n{shown}"
        );
    }
    // The services keep the machine's language: the service manager's own
    // environment holds it.
    let (ran, manager) = logged_in_as("root", port, &root, "systemctl show-environment");
    assert!(
        ran && manager.lines().any(|line| line == format!("LANG={GERMAN}")),
        "the service manager does not hold the machine's language:\n{manager}"
    );
    // Each breaker: the machine's language back in the session, and every
    // session's answer is no longer English -- where the breaker put it.
    for (variables, answers) in [
        (&["LC_MESSAGES"][..], 1..3),
        (&["LC_TIME", "LC_NUMERIC"][..], 3..5),
    ] {
        let breaker = command_line_broken(variables, GERMAN);
        run_as_root(port, &root, &breaker, false);
        // bash's own last word of a login on a terminal, in the language
        // the breaker put back: its German catalogue's `Abgemeldet`, no
        // longer `logout`.
        if variables == ["LC_MESSAGES"] {
            let shown = greeted("ada", port, &key, "@bounded:~");
            println!("ada's login on a terminal, broken in {variables:?}:\n{shown}");
            assert!(
                shown.lines().any(|line| line.trim_end() == "Abgemeldet")
                    && shown.lines().all(|line| line.trim_end() != "logout"),
                "ada's login on a terminal still ended in English with {variables:?} \
                 German:\n{shown}"
            );
        }
        let mut environment: Vec<String> = variables
            .iter()
            .map(|variable| format!("{variable}={GERMAN}"))
            .chain([format!("LANG={}", atomos_gettext::locale::COMMAND_LINE)])
            .collect();
        environment.sort_unstable();
        let environment = format!("[{}]", environment.join(" "));
        for (session, said) in every_session(port, &key, &root, true) {
            println!("{session}, broken in {variables:?}:\n{said}");
            let lines: Vec<&str> = said.lines().collect();
            let wanted: Vec<&str> = english.lines().collect();
            assert_eq!(
                lines.first().copied(),
                Some(environment.as_str()),
                "{session}: the breaker did not put {variables:?} back"
            );
            for line in answers.clone() {
                assert_ne!(
                    lines.get(line),
                    wanted.get(line),
                    "{session} still answered in English with {variables:?} German"
                );
            }
        }
        run_as_root(port, &root, &breaker, true);
        for (session, said) in every_session(port, &key, &root, true) {
            assert_eq!(
                said, english,
                "{session}, mended, did not answer in English"
            );
        }
    }
}
