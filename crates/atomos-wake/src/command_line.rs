// SPDX-License-Identifier: Apache-2.0

//! The wake broker's command line, `atomos-wake`: no word of its own, read
//! by its tree in `atomos-arguments`' model before anything starts (the
//! owner, 2026-12-23, D-20261223-0659-4), so that `--help` and `--version`
//! are answered as every program of atomos answers them and any other word
//! is refused in GNU's words with the usage status. systemd starts it for
//! its socket as the unit atomos-modules writes says
//! (`atomos_modules::desktop::broker`), with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The wake broker's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the program ends with: its help or its version said; failed, its
/// socket not there or no longer waited on -- the end of every run that
/// serves; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Wakes the suspended machine for a person's alarm: answers the person's alarm \
                  service on the socket systemd hands it as its standard input, and keeps one \
                  CLOCK_BOOTTIME_ALARM timer for each person at the moment asked. systemd \
                  starts it for its socket; what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named("atomos-wake", "Wake the machine for alarms")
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
            Some("atomos-wake [\"serve\"] is refused by its tree: extra operand 'serve'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--at"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-wake [\"--at\"] is refused by its tree: unrecognized option '--at'")
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line the
    /// modules write of it, read in their golden copies, and the files
    /// that hold them). Oracle: specification (the tree, by which the
    /// program reads its words).
    #[test]
    fn every_start_line_the_modules_write_is_read_by_the_tree() {
        let read = atomos_testkit_programs::command_line::unread_shipped(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(read.places, ["/etc/systemd/system/atomos-wake.service"]);
    }
}
