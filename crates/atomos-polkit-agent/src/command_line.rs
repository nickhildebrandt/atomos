// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The polkit agent's command line, `atomos-polkit-agent`: no word of its
//! own, read by its tree in `atomos-arguments`' model before anything
//! starts, GTK among it (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. It is to be started by
//! the compositor in the person's session, as the role of its trusted
//! prompt (decision 0244), with no word; nothing starts it yet.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

use crate::program;

/// The polkit agent's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 69, `EX_UNAVAILABLE` ([`program::UNAVAILABLE`]): no session to be the
/// agent of.
pub static UNAVAILABLE: Exit = Exit {
    status: program::UNAVAILABLE,
    meaning: "unavailable: the agent is in no desktop session, the system bus cannot be \
              reached, or polkitd refuses the registration",
};

/// 70, `EX_SOFTWARE` ([`program::SOFTWARE`]): its toolkit could not start.
pub static SOFTWARE: Exit = Exit {
    status: program::SOFTWARE,
    meaning: "software: GTK could not start",
};

/// What the agent ends with: ended as asked; its help or its version not
/// written; its command line refused; no session to be the agent of; or
/// its toolkit not started.
static EXITS: [&Exit; 5] = [&SUCCESS, &FAILURE, &USAGE, &UNAVAILABLE, &SOFTWARE];

/// The program.
static ROOT: Command = Command {
    description: "Registers on the system bus as the polkit authentication agent of the \
                  desktop session it runs in, and shows the person GNOME Shell's dialog for \
                  each request polkitd makes for a subject of that session; polkit's helper \
                  judges the answer. It serves until SIGTERM or SIGINT ends it. The \
                  compositor starts it in the person's session; what it says goes to the \
                  journal.",
    exits: &EXITS,
    ..Command::named(
        "atomos-polkit-agent",
        "Ask the person to authenticate for polkit",
    )
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::COMMAND_LINE;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, which it
    /// runs with, and an operand and an option, which it refuses, where
    /// it ignored them before. Oracle: specification (the tree takes no
    /// word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["serve"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-polkit-agent [\"serve\"] is refused by its tree: extra operand 'serve'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--replace"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-polkit-agent [\"--replace\"] is refused by its tree: unrecognized \
                 option '--replace'"
            )
        );
    }
}
