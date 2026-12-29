// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The shell's command line, `atomos-shell ROLE`: the component a process
//! is, one word of its [`Role`]s, read by its tree in `atomos-arguments`'
//! model before anything starts (the owner, 2026-12-23,
//! D-20261223-0659-4), as each component's unit starts it
//! (`atomos_programs::SHELL_PARTS`). A word that names none is refused in
//! GNU's words, listing the roles, with the usage status.

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, Operand, Program, SUCCESS, USAGE,
};

use crate::role::{ROLES, Role};

/// The shell's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What a component ends with: the session ended it, it failed -- its
/// connection to the compositor ended, or what it cannot run without
/// refused, which its unit starts it again after --, or its command line
/// was refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Runs one component of the atomos Desktop's shell, in a process of its own, \
                  connected to the compositor whose socket WAYLAND_DISPLAY names, which \
                  grants it the role of the unit it runs in.",
    operands: &[Operand::new(
        Argument::choice::<Role>("ROLE"),
        Arity::One,
        "the component this process is",
    )],
    exits: &EXITS,
    ..Command::named("atomos-shell", "Run a component of the shell")
};

/// The roles by their words, each the component's own ([`Role::word`]).
impl Choice for Role {
    const NAMES: &'static [&'static [&'static str]] = &[
        &[ROLES[0].word()],
        &[ROLES[1].word()],
        &[ROLES[2].word()],
        &[ROLES[3].word()],
    ];
    const VALUES: &'static [Self] = &ROLES;
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::COMMAND_LINE;
    use crate::role::{ROLES, Role};

    /// What `words` ask of the shell, or why they are refused.
    fn asked(words: &[&str]) -> Result<Vec<Role>, String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match read(&COMMAND_LINE, &words, &Environment::default()) {
            Ok(Asked::Run(invocation)) => invocation
                .operand::<Role>(0)
                .map_err(|unreadable| atomos_error::said(&unreadable)),
            Ok(Asked::Help(_) | Asked::Version) => Err("asked".to_owned()),
            Err(error) => Err(String::from_utf8_lossy(&error.refusal.text()).into_owned()),
        }
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- each role, every
    /// start line of a component's unit, a prefix of one, none, a word of
    /// none, two. Oracle: specification (the components the session's
    /// units start, `atomos_programs::SHELL_PARTS`; gnulib's `argmatch`).
    #[test]
    fn each_component_is_named_by_its_role_and_any_other_word_refused() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        let named: Vec<&str> = ROLES.iter().map(|role| role.word()).collect();
        assert_eq!(named, atomos_programs::SHELL_PARTS);
        for role in ROLES {
            assert_eq!(asked(&[role.word()]), Ok(vec![role]));
        }
        assert_eq!(asked(&["pan"]), Ok(vec![Role::Panel]));
        assert_eq!(asked(&[]).err().as_deref(), Some("missing role operand"));
        assert_eq!(
            asked(&["dock"]).err().as_deref(),
            Some(
                "invalid argument 'dock' for 'ROLE'\nValid arguments are:\n  - 'panel'\n  - \
                 'overview'\n  - 'switcher'\n  - 'close-dialog'"
            )
        );
        assert_eq!(
            asked(&["panel", "x"]).err().as_deref(),
            Some("extra operand 'x'")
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
        assert_eq!(
            read.places,
            [
                "/etc/systemd/system/atomos-shell-close-dialog.service",
                "/etc/systemd/system/atomos-shell-overview.service",
                "/etc/systemd/system/atomos-shell-panel.service",
                "/etc/systemd/system/atomos-shell-switcher.service"
            ]
        );
    }
}
