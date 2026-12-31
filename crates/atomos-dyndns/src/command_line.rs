// SPDX-License-Identifier: Apache-2.0

//! The dynamic DNS service's command line, `atomos-dyndns`: no word of its
//! own, read by its tree in `atomos-arguments`' model before it reads its
//! settings (the owner, 2026-12-23, D-20261223-0659-4), so that `--help`
//! and `--version` are answered as every program of atomos answers them
//! and any other word is refused in GNU's words with the usage status.
//! What it does is the settings file's and its credential's
//! ([`crate::settings`], [`crate::CREDENTIAL`]); its unit,
//! `atomos-dyndns.service`, starts it with no word.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

/// The dynamic DNS service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the service ends with: failed, its settings or its credential not
/// read or its loop broken -- it keeps the record until it is stopped, and
/// a stop is systemd's signal --; its help or its version said; or its
/// command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Keeps the instance's domain pointing at the machine's public address: learns \
                  the address from the public network's interface or from a provider, and where \
                  it changed updates the record by dyndns2 or by RFC 2136 signed with TSIG, as \
                  its settings file says, with the one credential systemd hands it. Its unit \
                  starts it; what it says goes to the journal.",
    exits: &EXITS,
    ..Command::named(
        "atomos-dyndns",
        "Keep the domain's record at the machine's public address",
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
    /// runs with, and an operand and an option, which it refuses. Oracle:
    /// specification (the tree takes no word; GNU's refusals).
    #[test]
    fn it_runs_with_no_word_and_refuses_any() {
        let ran = started(&COMMAND_LINE, &[] as &[&str]).unwrap_or_else(|why| panic!("{why}"));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
        assert_eq!(
            started(&COMMAND_LINE, &["example.org"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-dyndns [\"example.org\"] is refused by its tree: extra operand \
                 'example.org'"
            )
        );
        assert_eq!(
            started(&COMMAND_LINE, &["--once"])
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("atomos-dyndns [\"--once\"] is refused by its tree: unrecognized option '--once'")
        );
    }
}
