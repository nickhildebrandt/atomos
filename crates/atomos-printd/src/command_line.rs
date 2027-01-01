// SPDX-License-Identifier: Apache-2.0

//! The print service's command line, `atomos-printd`: no word of its own,
//! read by its tree in `atomos-arguments`' model before anything starts
//! (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. systemd
//! starts it for its socket as the unit atomos-modules writes says
//! (`atomos_modules::printing`), with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The print service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: ended, nobody having asked for a minute and
/// no job left; failed, its socket or its state directory not there or its
/// socket shut down; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Serves IPP to the machine's programs on the socket systemd hands it as its \
                  standard input, and prints each job over IPPS on a device the configuration \
                  names, keeping the job's document in the state directory systemd names \
                  until the job is over. It ends once nobody asked for a minute and no job is \
                  left. systemd starts it for its socket; what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named("atomos-printd", "Serve the machine's printing")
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
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["serve"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-printd [\"serve\"] is refused by its tree: extra operand 'serve'")
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--print"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-printd [\"--print\"] is refused by its tree: unrecognized option \
                 '--print'"
            )
        );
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
        assert_eq!(read.places, ["/etc/systemd/system/atomos-printd.service"]);
    }
}
