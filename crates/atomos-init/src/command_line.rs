// SPDX-License-Identifier: Apache-2.0

//! `atomos-init`'s command line as a program of the started system,
//! `atomos-init consoles-onto-the-screen`, read by its tree in
//! `atomos-arguments`' model before anything else it does (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other word is
//! refused in GNU's words with the usage status, 2.
//!
//! The tree is the program's, never PID 1's: whether it runs as the
//! machine's first process is decided before it is read
//! ([`crate::boot::as_a_program`]), and the kernel's words PID 1 is handed
//! are read as the kernel reads them ([`crate::boot`]), which is no option
//! grammar. The one thing it does is a command beneath the root, not the
//! root's own: a root with a command beneath it runs nothing itself, so
//! that no word, or any other, is refused rather than read as it.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

use crate::boot::CONSOLES_ONTO_THE_SCREEN;

/// `atomos-init`'s command line as a program of the started system.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What it ends with: every console on the screen, or no screen to put
/// one on; a console the kernel would not map, said why on standard
/// error; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `consoles-onto-the-screen`: every console put on the first
/// framebuffer (decision 0269).
pub static CONSOLES: Command = Command {
    description: "Maps virtual console 1, and with it every console the framebuffer console \
                  takes, to the first framebuffer, /dev/fb0, where the kernel's line keeps \
                  them off the screen so that the firmware's logo stays (decision 0269), and \
                  says so on standard error. A machine without a framebuffer has nothing to \
                  map: its consoles are its serial line, and nothing failed. Exits 0 with \
                  every console on the screen, 1 where the kernel refused the mapping, said \
                  why. atomos-consoles.service runs it, as root with no capability.",
    exits: &EXITS,
    ..Command::named(CONSOLES_ONTO_THE_SCREEN, "Put every console on the screen")
};

/// The program.
static ROOT: Command = Command {
    description: "PID 1 inside the built image: run by the kernel as the machine's first \
                  process, it boots the system and reads the kernel's command line as the \
                  kernel reads it, not by this tree. Run as any other process -- or as the \
                  first of a unit's own PID namespace, given its one command alone -- it is \
                  a program of the started system, which this tree reads.",
    commands: &[&CONSOLES],
    exits: &EXITS,
    ..Command::named(
        "atomos-init",
        "Boot the image, and put its consoles on the screen",
    )
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, CONSOLES};
    use crate::boot::{CONSOLES_ONTO_THE_SCREEN, IN_THE_ROOT};

    /// Verifies: REQ-ARG-17. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the one start line,
    /// as `atomos-consoles.service` writes it. Oracle: specification
    /// (docs/boot/atomos-init.md: the root's program and its one word,
    /// read as the command it is meant to run).
    #[test]
    fn the_start_line_is_read_as_its_one_command() {
        assert!(
            IN_THE_ROOT.ends_with(&format!("/{}", COMMAND_LINE.root.name)),
            "{IN_THE_ROOT}"
        );
        let ran = started(&COMMAND_LINE, &[CONSOLES_ONTO_THE_SCREEN])
            .unwrap_or_else(|why| panic!("{why}"));
        assert!(std::ptr::eq(ran.command(), &raw const CONSOLES));
        assert!(ran.given.is_empty() && ran.operands.is_empty());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, a word of
    /// the kernel's that names no command, a prefix of the command, and an
    /// operand after the command. Oracle: specification (GNU's refusals;
    /// the nearest command named).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing command"),
            (&["splash"][..], "unknown command 'splash'"),
            (
                &["consoles"][..],
                "unknown command 'consoles'\nThe nearest command is 'consoles-onto-the-screen'.",
            ),
            (
                &[CONSOLES_ONTO_THE_SCREEN, "again"][..],
                "extra operand 'again'",
            ),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-init {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }
}
