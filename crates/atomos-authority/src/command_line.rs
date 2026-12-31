// SPDX-License-Identifier: Apache-2.0

//! The authority's command line, `atomos-authority TABLE`: the path of the
//! image's table, read by its tree in `atomos-arguments`' model before
//! anything starts (the owner, 2026-12-23, D-20261223-0659-4), so that
//! `--help` and `--version` are answered as every program of atomos
//! answers them and any other word is refused in GNU's words with the
//! usage status. systemd starts it for its name on the system bus as the
//! unit the module `authority` declares says, with the one table an image
//! lays (`atomos_authority_model::table::LAID`).

use std::path::PathBuf;

use atomos_arguments::{
    Argument, Arity, Command, Exit, FAILURE, Invocation, Kind, Operand, Program, SUCCESS, USAGE,
};

/// The authority's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the program ends with: its bus ended, or its help or its version
/// said; failed, its table unread or its name another's; or its command
/// line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Answers polkit's checks on the system bus by the image's table, read at its \
                  start: no check is answered from anything else. systemd starts it for its \
                  name's first call; what it says goes to the journal.",
    operands: &[Operand::new(
        Argument::new("TABLE", Kind::Path),
        Arity::One,
        "the image's table of actions, as the build compiles it",
    )],
    exits: &EXITS,
    ..Command::named("atomos-authority", "Answer polkit's checks")
};

/// The table `invocation` names; nothing where it names none, which the
/// tree's reading never gives.
#[must_use]
pub fn table(invocation: &Invocation) -> Option<PathBuf> {
    invocation.operand::<PathBuf>(0).ok()?.into_iter().next()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_arguments::{Invocation, faults};
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, table};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the image's table,
    /// which it runs with; no word, two, and an option, which it refuses.
    /// Oracle: specification (the tree takes one table; GNU's refusals).
    #[test]
    fn it_runs_with_its_table_and_refuses_anything_else() {
        let ran = started(&COMMAND_LINE, &["/usr/lib/atomos-authority/table.json"])
            .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            table(&ran),
            Some(PathBuf::from("/usr/lib/atomos-authority/table.json"))
        );
        let cases: [(&[&str], &str); 3] = [
            (&[], "missing table operand"),
            (&["a.json", "b.json"], "extra operand 'b.json'"),
            (&["--table"], "unrecognized option '--table'"),
        ];
        for (words, why) in cases {
            let refused = started(&COMMAND_LINE, words)
                .err()
                .map(|why| why.to_string());
            let said = refused
                .as_deref()
                .and_then(|refused| refused.split_once("is refused by its tree: "))
                .map(|(_, why)| why);
            assert_eq!(said, Some(why), "{words:?}: {refused:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of the
    /// root with no operand, which only a hand-made invocation is. Oracle:
    /// specification (no table named: nothing to serve by).
    #[test]
    fn an_invocation_the_tree_never_gives_names_no_table() {
        let none = Invocation {
            path: vec![COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(table(&none), None);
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
            ["/etc/systemd/system/atomos-authority.service"]
        );
    }
}
