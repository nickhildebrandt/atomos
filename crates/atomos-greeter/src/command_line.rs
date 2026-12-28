// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter's command line, `atomos-greeter`: no word of its own, read
//! by its tree in `atomos-arguments`' model before anything else it does
//! (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. The
//! compositor in greeter mode starts it with no word
//! (`atomos_compositor::shell::greeter::WORDS`): what it needs comes by its
//! descriptors and its environment.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The greeter's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 69, `EX_UNAVAILABLE`: no connection to the login daemon, or one lost.
pub static UNAVAILABLE: Exit = Exit {
    status: 69,
    meaning: "unavailable: no connection to the login daemon, or it was lost",
};

/// 70, `EX_SOFTWARE`: the toolkit could not start.
pub static SOFTWARE: Exit = Exit {
    status: 70,
    meaning: "software: the toolkit could not start",
};

/// What the greeter ends with: ended as asked -- the person's session
/// started, its unit stopped --; failed, its help or its version not
/// written; its command line refused; no connection to the daemon; or no
/// toolkit.
static EXITS: [&Exit; 5] = [&SUCCESS, &FAILURE, &USAGE, &UNAVAILABLE, &SOFTWARE];

/// The program.
static ROOT: Command = Command {
    description: "Shows the login screen: the people of the machine and the prompt of the \
                  one chosen, asking the login daemon on the connection the compositor in \
                  greeter mode made and hands it at the descriptor ATOMOS_LOGIN_SOCKET names, \
                  on the Wayland socket WAYLAND_SOCKET names. That compositor starts it as its \
                  one client, and ends with it; what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named("atomos-greeter", "Show the login screen")
};

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, SOFTWARE, UNAVAILABLE};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, which it
    /// runs with, and an operand and an option, which it refuses. Oracle:
    /// specification (the tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        let refused = |words: &[&str]| {
            started(&COMMAND_LINE, words)
                .err()
                .map(|why| why.to_string())
        };
        assert_eq!(
            refused(&["greet"]).as_deref(),
            Some("atomos-greeter [\"greet\"] is refused by its tree: extra operand 'greet'")
        );
        assert_eq!(
            refused(&["--login-socket=3"]).as_deref(),
            Some(
                "atomos-greeter [\"--login-socket=3\"] is refused by its tree: unrecognized \
                 option '--login-socket=3'"
            )
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (the one starter: the
    /// compositor in greeter mode, `shell::greeter`'s spawn). Oracle:
    /// specification (the words it starts the greeter with after its path,
    /// read by the tree as a command to run).
    #[test]
    fn the_compositor_starts_it_with_words_its_tree_reads() {
        let words: Vec<&OsStr> = atomos_compositor::shell::greeter::WORDS
            .iter()
            .map(|word| OsStr::from_bytes(word.to_bytes()))
            .collect();
        let ran = started(&COMMAND_LINE, &words).unwrap_or_else(|why| panic!("{why}"));
        assert!(std::ptr::eq(ran.command(), COMMAND_LINE.root));
    }

    /// Verifies: REQ-ARG-17. Technique: partition (each status of the
    /// greeter's own a greeter's compositor ends with). Oracle:
    /// specification (the compositor ends with its greeter's status, and
    /// its tree lists each, `atomos_compositor::command_line`).
    #[test]
    fn the_compositor_s_table_holds_each_status_of_the_greeter_s_own() {
        let compositor = &atomos_compositor::command_line::COMMAND_LINE;
        for own in [&UNAVAILABLE, &SOFTWARE] {
            assert!(
                compositor
                    .exits
                    .iter()
                    .any(|exit| exit.status == own.status),
                "{own:?}"
            );
        }
    }
}
