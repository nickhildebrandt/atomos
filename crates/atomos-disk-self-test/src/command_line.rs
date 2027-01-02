// SPDX-License-Identifier: Apache-2.0

//! The self-test's command line, `atomos-disk-self-test short|extended`,
//! read by its tree in `atomos-arguments`' model before anything starts
//! (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other command line is refused in GNU's words with the usage status,
//! 2, and no disk looked for. Its timers' units start it with the one word
//! of their kind ([`kind`]).

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, Invocation, Operand, Program, SUCCESS, USAGE,
};
use atomos_hardware::self_test::Kind;

/// The self-test's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 1: a disk said its last self-test failed, which its run says at the
/// journal's critical level; its new test was started all the same.
static FAILED: Exit = Exit {
    status: 1,
    meaning: "failed: a disk said its last self-test failed; its new self-test was started all \
              the same",
};

/// Every status the program ends with.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILED, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Gives each disk atomos holds whole -- the one it started from and its pools' \
                  members, where atomos took the whole disk -- the self-test of the kind named, \
                  and hands every other disk no command; a test that runs is not cut short, a \
                  disk in standby is not woken, and a disk in doubt is not tested. Its timers' \
                  units start it; what it says goes to the journal.",
    operands: &[Operand::new(
        Argument::choice::<Asked>("KIND"),
        Arity::One,
        "short: the disk's own checks of a few minutes; extended: besides them, a read of its \
         whole surface",
    )],
    exits: &EXITS,
    ..Command::named(
        "atomos-disk-self-test",
        "Give the disks atomos holds whole their self-test",
    )
};

/// A kind of self-test, by the word the units start it with
/// ([`Kind::word`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked(pub Kind);

/// The kinds by their words.
impl Choice for Asked {
    const NAMES: &'static [&'static [&'static str]] =
        &[&[Kind::Short.word()], &[Kind::Extended.word()]];
    const VALUES: &'static [Self] = &[Self(Kind::Short), Self(Kind::Extended)];
}

/// The kind of self-test `invocation` asks for; nothing where its operand
/// does not read as the tree declares it, which the tree's reading never
/// gives.
#[must_use]
pub fn kind(invocation: &Invocation) -> Option<Kind> {
    let Asked(kind) = invocation.operand::<Asked>(0).ok()?.into_iter().next()?;
    Some(kind)
}

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_hardware::self_test::Kind;
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, kind};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each kind by its word.
    /// Oracle: specification (the words the units start it with, roadmap
    /// M7.92).
    #[test]
    fn each_kind_is_read_by_its_word() {
        for asked in Kind::ALL {
            let invocation =
                started(&COMMAND_LINE, &[asked.word()]).unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(kind(&invocation), Some(asked));
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no kind, two kinds, a
    /// word that names none, an option it has not. Oracle: specification
    /// (GNU's refusals).
    #[test]
    fn a_command_line_that_asks_no_one_kind_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing kind operand"),
            (&["short", "extended"][..], "extra operand 'extended'"),
            (&["long"][..], "invalid argument 'long' for 'KIND'"),
            (&["--now", "short"][..], "unrecognized option '--now'"),
        ] {
            let refused = started(&COMMAND_LINE, words)
                .map_err(|why| why.to_string())
                .err()
                .unwrap_or_else(|| panic!("{words:?} is read"));
            assert!(refused.contains(refusal), "{words:?}: {refused}");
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
        assert_eq!(
            read.places,
            [
                "/etc/systemd/system/atomos-disk-self-test-extended.service",
                "/etc/systemd/system/atomos-disk-self-test-short.service"
            ]
        );
    }
}
