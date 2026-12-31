// SPDX-License-Identifier: Apache-2.0

//! The search service's command line, `atomos-search serve`: one command,
//! read by its tree in `atomos-arguments`' model before anything starts
//! (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. The
//! person's service manager starts it as its unit says
//! (`atomos_modules::desktop::search_unit`), and the shell's hidden entry
//! names the same line.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The search service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: the session's end, its index kept; a
/// failure that kept it from serving, said to the journal, after which its
/// manager starts it again; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `serve`: the service.
pub static SERVE: Command = Command {
    description: "Holds every name of the home in memory, follows the home's changes and \
                  answers the shell's search for file names on the session bus \
                  (org.gnome.Shell.SearchProvider2) until the session ends. The home is \
                  HOME's; the bus is DBUS_SESSION_BUS_ADDRESS's, else the one in \
                  XDG_RUNTIME_DIR.",
    exits: &EXITS,
    ..Command::named("serve", "Serve the search of the person's home")
};

/// The program.
static ROOT: Command = Command {
    description: "The person's search service of the atomos Desktop. The person's service \
                  manager starts it as `atomos-search serve`; what it says goes to the \
                  journal.",
    commands: &[&SERVE],
    exits: &EXITS,
    ..Command::named("atomos-search", "Search the names of a person's home")
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit_programs::command_line::started;

    use super::{COMMAND_LINE, SERVE};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the one command, no
    /// command, an unknown one, an extra operand and an unknown option.
    /// Oracle: specification (the tree; GNU's refusals).
    #[test]
    fn it_serves_by_its_one_command_and_refuses_any_other_word() {
        let serving = started(&COMMAND_LINE, &["serve"]).unwrap_or_else(|why| panic!("{why}"));
        assert!(std::ptr::eq(serving.command(), &raw const SERVE));
        assert!(serving.given.is_empty() && serving.operands.is_empty());
        for (words, refusal) in [
            (&[][..], "missing command"),
            (&["walk"][..], "unknown command 'walk'"),
            (&["serve", "again"][..], "extra operand 'again'"),
            (&["serve", "--quiet"][..], "unrecognized option '--quiet'"),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-search {words:?} is refused by its tree: {refusal}"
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
        let read = atomos_testkit_programs::command_line::unread_shipped(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(read.places, ["/usr/lib/systemd/user/atomos-search.service"]);
    }
}
