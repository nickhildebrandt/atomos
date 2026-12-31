// SPDX-License-Identifier: Apache-2.0

//! The location service's command line, `atomos-location`: no word of its
//! own, read by its tree in `atomos-arguments`' model before it takes the
//! socket systemd hands it (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. What it does is the build's settings
//! ([`crate::settings::FILE`]). Nothing starts it yet: systemd is to, for
//! its socket and with no word, once the desktop's images carry it
//! (roadmap M12.65).

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The location service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: idle; failed, no socket handed, its
/// settings or its key not read, or its loop broken; or its command line
/// refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Says where the machine is to the applications a person granted it, precisely \
                  or approximately, from the sources the build allows, and answers \
                  de.ts13.atomos.Location on the socket systemd hands it until nobody asked for \
                  a while. Nothing starts it yet: systemd is to, for its socket, once the \
                  desktop's images carry it (roadmap M12.65). What it says goes to the journal.",
    exits: &EXITS,
    ..Command::named(
        "atomos-location",
        "Say where the machine is to the applications granted it",
    )
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit_programs::command_line::started;

    use super::COMMAND_LINE;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, which it
    /// runs with, and an option and an operand, which it refuses. Oracle:
    /// specification (the tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["--serve", "now"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-location [\"--serve\", \"now\"] is refused by its tree: unrecognized \
                 option '--serve'"
            )
        );
        assert_eq!(
            started(&COMMAND_LINE, &["now"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-location [\"now\"] is refused by its tree: extra operand 'now'")
        );
    }
}
