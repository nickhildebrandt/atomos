// SPDX-License-Identifier: Apache-2.0

//! `atomos-init`'s command line as a program of the started system,
//! `atomos-init COMMAND`, read by its tree in `atomos-arguments`' model
//! before anything else it does (the owner, 2026-12-23,
//! D-20261223-0659-4), so that `--help` and `--version` are answered as
//! every program of atomos answers them and any other word is refused in
//! GNU's words with the usage status, 2. Each command is one of its words
//! ([`crate::boot::AS_A_PROGRAM`], and the modes of
//! [`crate::emergency::Mode`]), asked alone by the unit that runs it.
//!
//! The tree is the program's, never PID 1's: whether it runs as the
//! machine's first process is decided before it is read
//! ([`crate::boot::as_a_program`]), and the kernel's words PID 1 is handed
//! are read as the kernel reads them ([`crate::boot`]), which is no option
//! grammar. What it does is a command beneath the root, not the root's
//! own: a root with commands beneath it runs nothing itself, so that no
//! word, or any other, is refused rather than read as one.

use atomos_arguments::{Command, Exit, FAILURE, Program, SUCCESS, USAGE};

use crate::boot::{
    CONSOLES_ONTO_THE_SCREEN, HOLD_THE_CONSOLE, HOLD_THE_CONSOLE_IN_FRONT, HOST_KEY_OPENED,
    KEEP_THE_SEALED_HOST_KEY, SEALING_ALLOWED,
};

/// `atomos-init`'s command line as a program of the started system.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What it ends with: done; what was asked failed, said why on standard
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

/// `hold-the-console`: a compositor's session's console held for the
/// session's life (decision 0293, rule 2).
pub static HOLD: Command = Command {
    description: "Holds the console systemd hands it on standard input as the controlling \
                  terminal of a session of its own, so that no process of the person's ever \
                  takes it, until the session's unit, bound to it, is stopped (decision 0293, \
                  rule 2). Exits 0 once let go, 1 where the console could not be held or was \
                  hung up.",
    exits: &EXITS,
    ..Command::named(HOLD_THE_CONSOLE, "Hold a compositor's session's console")
};

/// `hold-the-console-in-front`: the login screen's console held as
/// [`HOLD`] holds one, and brought to the front once held (decision 0269,
/// decision 0293 rule 2).
pub static HOLD_IN_FRONT: Command = Command {
    description: "Holds the console systemd hands it on standard input as hold-the-console \
                  does, and once it holds it, asks the kernel to bring it to the front \
                  (VT_ACTIVATE), so that the login screen, started while another session's \
                  console is in front, is the console shown. A terminal that is no virtual console \
                  is held all the same, and said so. Exits 0 once let go, 1 where the console \
                  could not be held or was hung up.",
    exits: &EXITS,
    ..Command::named(
        HOLD_THE_CONSOLE_IN_FRONT,
        "Hold the login screen's console, and bring it to the front",
    )
};

/// `sealing-allowed`: whether the SSH host key made at this start may be
/// sealed to the TPM (decision 0065).
pub static SEALING: Command = Command {
    description: "Says whether the SSH host key made at this start may be sealed to the TPM -- \
                  PCR 12 holds noughts -- before the TPM is asked anything (decision 0065). \
                  Exits 0 where it may, 1 where it may not, said why.",
    exits: &EXITS,
    ..Command::named(
        SEALING_ALLOWED,
        "Say whether the SSH host key may be sealed",
    )
};

/// `keep-the-sealed-host-key`: the key sealed at this start kept on the
/// ESP.
pub static KEEP: Command = Command {
    description: "Proves the sealing systemd-creds made of the SSH host key made at this start, \
                  and puts it and its record on the ESP where none is, in one process. Exits 0 \
                  where it is kept, 1 where it is not, said why and what stays.",
    exits: &EXITS,
    ..Command::named(
        KEEP_THE_SEALED_HOST_KEY,
        "Keep the SSH host key sealed at this start",
    )
};

/// `host-key-opened`: whether the sealed SSH host key PID 1 handed on is
/// in place.
pub static OPENED: Command = Command {
    description: "Says, where the sealed SSH host key PID 1 handed on is not in place, why, \
                  that this start offers no SSH, and the next step; nothing where it is. Exits \
                  0: the unit's stop is no step of the boot's.",
    exits: &EXITS,
    ..Command::named(
        HOST_KEY_OPENED,
        "Say whether the sealed SSH host key opened",
    )
};

/// `emergency`: systemd's emergency mode said on every console.
pub static EMERGENCY: Command = Command {
    description: "Says systemd's emergency mode on the screen and every console -- what failed, \
                  the version and the step a person can take -- in place of a login no console \
                  has, and waits for Enter on any of them (D-20261226-1715). Exits 0 once the \
                  start is tried again, 1 where no console is left to press Enter on.",
    exits: &EXITS,
    ..Command::named("emergency", "Say the emergency mode on every console")
};

/// `rescue`: systemd's rescue mode said on every console.
pub static RESCUE: Command = Command {
    description: "Says systemd's rescue mode as emergency says its own: the machine's file \
                  systems mounted, its services not started (D-20261226-1715).",
    exits: &EXITS,
    ..Command::named("rescue", "Say the rescue mode on every console")
};

/// The program.
static ROOT: Command = Command {
    description: "PID 1 inside the built image: run by the kernel as the machine's first \
                  process, it boots the system and reads the kernel's command line as the \
                  kernel reads it, not by this tree. Run as any other process -- or as the \
                  first of a unit's own PID namespace, given one of its commands alone -- it \
                  is a program of the started system, which this tree reads.",
    commands: &[
        &CONSOLES,
        &HOLD,
        &HOLD_IN_FRONT,
        &SEALING,
        &KEEP,
        &OPENED,
        &EMERGENCY,
        &RESCUE,
    ],
    exits: &EXITS,
    ..Command::named(
        "atomos-init",
        "Boot the image, and serve its started system",
    )
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, EMERGENCY, RESCUE};
    use crate::boot::{AS_A_PROGRAM, CONSOLES_ONTO_THE_SCREEN, IN_THE_ROOT};
    use crate::emergency::Mode;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each of its words, as
    /// its units write them, and each mode. Oracle: specification
    /// (docs/boot/atomos-init.md: the root's program and its words alone,
    /// each read as the command it names).
    #[test]
    fn each_word_is_read_as_its_command() {
        assert!(
            IN_THE_ROOT.ends_with(&format!("/{}", COMMAND_LINE.root.name)),
            "{IN_THE_ROOT}"
        );
        for word in AS_A_PROGRAM {
            let ran = started(&COMMAND_LINE, &[word]).unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(ran.command().name, word);
            assert!(ran.given.is_empty() && ran.operands.is_empty());
        }
        for (mode, command) in [(Mode::Emergency, &EMERGENCY), (Mode::Rescue, &RESCUE)] {
            let ran = started(&COMMAND_LINE, &[mode.word()]).unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(ran.command(), command));
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, a word of
    /// the kernel's that names no command, and an operand after a command.
    /// Oracle: specification (GNU's refusals).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing command"),
            (&["splash"][..], "unknown command 'splash'"),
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
