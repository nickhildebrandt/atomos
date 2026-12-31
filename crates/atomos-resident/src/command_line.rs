// SPDX-License-Identifier: Apache-2.0

//! The holder's command line, `atomos-resident [LIST]`: the path of the
//! list it holds at most, read by its tree in `atomos-arguments`' model
//! before anything starts (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other command line is refused in GNU's words with
//! the usage status. systemd starts it with no word, as the unit
//! atomos-modules writes says (`atomos_modules::sleep::resident`); a test
//! of the program names another list.

use atomos_arguments::{
    Argument, Arity, Command, Exit, FAILURE, Kind, Operand, Program, SUCCESS, USAGE,
};

/// The holder's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What it ends with: its stop, after it held; its list not read, or its
/// wait for the stop failed; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Holds every file the way to sleep and back reads in memory, locked, until \
                  systemd stops it (decision 0400): reads its list, holds each file of it, \
                  tells systemd it is ready with what it holds, and lets go at its stop. \
                  systemd starts it on every machine that may sleep; what it says goes to the \
                  journal.",
    operands: &[Operand::new(
        Argument::new("LIST", Kind::Path),
        Arity::Optional,
        "the list of the files it holds, the image's where none is given",
    )],
    exits: &EXITS,
    ..Command::named(
        "atomos-resident",
        "Hold the way to sleep and back in memory",
    )
};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::COMMAND_LINE;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, which its
    /// unit starts it with, and a list's path, which a test names. Oracle:
    /// specification (decision 0400's unit; the tree takes one path at
    /// most).
    #[test]
    fn it_runs_with_no_word_or_a_list_s_path() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(ran.operand::<PathBuf>(0), Ok(Vec::new()));
        let named = started(&COMMAND_LINE, &["/run/list"]).unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            named.operand::<PathBuf>(0),
            Ok(vec![PathBuf::from("/run/list")])
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- two lists, an option
    /// it does not know. Oracle: specification (the tree; GNU's refusals).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&["/a", "/b"][..], "extra operand '/b'"),
            (&["--list=/a"][..], "unrecognized option '--list=/a'"),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-resident {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line the
    /// modules write of it, read in their golden copies, and the files
    /// that hold them). Oracle: specification (the tree, by which the
    /// program reads its words).
    #[test]
    fn every_start_line_the_modules_write_is_read_by_the_tree() {
        let read = atomos_testkit::command_line::unread_shipped(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(read.places, ["/etc/systemd/system/atomos-resident.service"]);
    }
}
