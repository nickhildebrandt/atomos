// SPDX-License-Identifier: Apache-2.0

//! The firewall owner's command line, `atomos-firewall`: no word of its
//! own, read by its tree in `atomos-arguments`' model, so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status, the
//! table then taken by nobody. Its unit, `atomos-firewall.service`, starts
//! it with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The firewall owner's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the program ends with: stopped as systemd asked; failed, the
/// table not taken or not loaded, or the serving not gone on; or its
/// command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Takes atomos's table of the packet filter on a socket of its own, loads the \
                  machine's ruleset into it in one transaction, says each difference the \
                  kernel's table shows from it, and serves the declared writers of its sets \
                  until systemd stops it. Its unit starts it at every boot, before the first \
                  network comes up.",
    exits: &EXITS,
    ..Command::named(
        "atomos-firewall",
        "Own the packet filter's table and load the machine's ruleset into it",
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
    /// runs with, and an operand and an option, which it refuses. Oracle:
    /// specification (the tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(ran.command().name, "atomos-firewall");
        for words in [vec!["load"], vec!["--table"]] {
            assert!(started(&COMMAND_LINE, &words).is_err(), "{words:?} is read");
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
        assert_eq!(read.places, ["/etc/systemd/system/atomos-firewall.service"]);
    }
}
