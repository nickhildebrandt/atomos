// SPDX-License-Identifier: Apache-2.0

//! The login daemon's command line: `atomos-login serve --socket=PATH
//! --attempts=PATH --offline=PATH`, the daemon, or `atomos-login verify --socket=PATH`,
//! the program `pam_exec` runs (decision 0270), read by its tree in
//! `atomos-arguments`' model before anything starts (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other command
//! line is refused in GNU's words with the usage status, 2 (CLI-050).
//!
//! Two commands, the daemon one of them, not the daemon's flags at the
//! root with `verify` beside them: a root with commands beneath it names
//! one with its first word and runs nothing itself, so that a word that
//! names no command is refused as one, never read as the daemon's. Each
//! path is named by its option, as before: two paths of different kinds
//! are not told apart by their order, and the PAM line stays the one
//! decision 0270 wrote. Both are required, each refused as a missing
//! option where it is not given.

use atomos_arguments::{Argument, Command, Exit, Flag, Kind, Program, Relation, SUCCESS, USAGE};

/// The login daemon's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 1, failed -- could not do what was asked (CLI-050): the daemon could
/// not serve, said in the journal; to `verify`, the account waits before
/// its next attempt, the seconds on standard output, and the daemon judges
/// no password of it now (REQ-LOGIN-32).
pub static FAILED: Exit = Exit {
    status: 1,
    meaning: "failed: the daemon could not serve; to verify, the account waits before its \
              next attempt, the seconds on standard output",
};

/// 3: `verify` could not ask the daemon, or the daemon failed closed: no
/// verdict (REQ-LOGIN-32, REQ-LOGIN-34).
pub static UNAVAILABLE: Exit = Exit {
    status: 3,
    meaning: "verify: the daemon could not be asked, or failed closed",
};

/// 4: `verify`'s password was refused, or the account may not log in now
/// -- done, and the subject does not hold (CLI-050; REQ-LOGIN-32).
pub static REFUSED: Exit = Exit {
    status: 4,
    meaning: "verify: the password was refused, or the account may not log in now",
};

/// Every status the program gives.
static EXITS: [&Exit; 5] = [&SUCCESS, &FAILED, &USAGE, &UNAVAILABLE, &REFUSED];

/// `--socket=PATH`: the daemon's socket, which `serve` binds and `verify`
/// asks on.
pub static SOCKET: Flag = Flag::long(
    "socket",
    "the daemon's socket: the one it binds, or the one verify asks on",
)
.takes(Argument::new("PATH", Kind::Path));

/// `--attempts=PATH`: the file every account's failed attempts are kept in.
pub static ATTEMPTS: Flag = Flag::long(
    "attempts",
    "the file every account's failed attempts are kept in",
)
.takes(Argument::new("PATH", Kind::Path));

/// `--offline=PATH`: the file every account's line of tries at the TPM is
/// kept in (`crate::offline`).
pub static OFFLINE: Flag = Flag::long(
    "offline",
    "the file every account's line of tries at the TPM is kept in",
)
.takes(Argument::new("PATH", Kind::Path));

/// `serve`: the daemon.
pub static SERVE: Command = Command {
    description: "Serves de.ts13.atomos.Login on the socket it binds, readable and writable \
                  by every account -- whom it answers is decided per connection --, keeps \
                  every account's failed sign-ins in the file --attempts names and its \
                  line of tries at the TPM in the file --offline names, and runs until \
                  SIGTERM or SIGINT. Its unit names all three.",
    flags: &[&SOCKET, &ATTEMPTS, &OFFLINE],
    relations: &[
        Relation::AtLeastOne(&[&SOCKET]),
        Relation::AtLeastOne(&[&ATTEMPTS]),
        Relation::AtLeastOne(&[&OFFLINE]),
    ],
    exits: &[&SUCCESS, &FAILED, &USAGE],
    ..Command::named("serve", "Serve the login daemon")
};

/// `verify`: a password judged by the daemon, for PAM.
pub static VERIFY: Command = Command {
    description: "Judges a password by the daemon on the socket, for pam_exec (decision \
                  0270): the password on standard input, the account in PAM_USER, what the \
                  daemon says on standard output.",
    flags: &[&SOCKET],
    relations: &[Relation::AtLeastOne(&[&SOCKET])],
    exits: &EXITS,
    ..Command::named("verify", "Judge a password by the daemon, for PAM")
};

/// The program.
static ROOT: Command = Command {
    description: "The login daemon of the atomos Desktop, between the greeter and PAM \
                  (roadmap M22.16): systemd starts the daemon; PAM runs verify for every \
                  other service that asks a person's password.",
    commands: &[&SERVE, &VERIFY],
    exits: &EXITS,
    ..Command::named(
        "atomos-login",
        "Judge the passwords of the machine's persons",
    )
};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{ATTEMPTS, COMMAND_LINE, FAILED, OFFLINE, REFUSED, SERVE, SOCKET, VERIFY};
    use crate::verify::Verdict;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17, REQ-LOGIN-31. Technique: partition -- the
    /// daemon with its three paths in any order and spelling, and `verify`
    /// as the PAM line of decision 0270 runs it. Oracle: specification
    /// (docs/desktop/login.md's PAM line; `getopt_long`).
    #[test]
    fn each_command_is_read_with_its_paths() {
        for words in [
            &[
                "serve",
                "--socket",
                "/run/s",
                "--attempts",
                "/var/a",
                "--offline",
                "/var/o",
            ][..],
            &[
                "serve",
                "--offline=/var/o",
                "--attempts=/var/a",
                "--socket=/run/s",
            ][..],
        ] {
            let serving = started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(serving.command(), &raw const SERVE));
            assert_eq!(
                (
                    serving.value::<PathBuf>(&SOCKET),
                    serving.value::<PathBuf>(&ATTEMPTS),
                    serving.value::<PathBuf>(&OFFLINE)
                ),
                (
                    Ok(Some(PathBuf::from("/run/s"))),
                    Ok(Some(PathBuf::from("/var/a"))),
                    Ok(Some(PathBuf::from("/var/o")))
                )
            );
        }
        let pam = [
            "verify",
            "--socket",
            "/run/atomos-login/de.ts13.atomos.Login",
        ];
        let verifying = started(&COMMAND_LINE, &pam).unwrap_or_else(|why| panic!("{why}"));
        assert!(std::ptr::eq(verifying.command(), &raw const VERIFY));
        assert_eq!(
            verifying.value::<PathBuf>(&SOCKET),
            Ok(Some(PathBuf::from(crate::protocol::SOCKET)))
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each way the old
    /// reader refused: no command, a path missing, a path to `verify` it
    /// does not take, a path with no argument, an operand. Oracle:
    /// specification (GNU's refusals; a required option missing).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing command"),
            (&["--socket", "/a"][..], "unrecognized option '--socket'"),
            (
                &["serve", "--socket", "/a"][..],
                "missing option '--attempts'",
            ),
            (
                &["serve", "--attempts", "/a"][..],
                "missing option '--socket'",
            ),
            (
                &["serve", "--socket", "/a", "--attempts", "/b"][..],
                "missing option '--offline'",
            ),
            (&["verify"][..], "missing option '--socket'"),
            (
                &["verify", "--attempts", "/a"][..],
                "unrecognized option '--attempts'",
            ),
            (
                &["verify", "--socket"][..],
                "option '--socket' requires an argument",
            ),
            (&["verify", "--socket", "/a", "b"][..], "extra operand 'b'"),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-login {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }

    /// Verifies: REQ-LOGIN-32. Technique: partition -- each verdict.
    /// Oracle: specification (REQ-LOGIN-32 as amended 2026-12-27: 0, 4
    /// refused, 1 waits with the seconds, 3; 2 the usage status alone).
    #[test]
    fn each_verdict_ends_with_a_status_of_verify_s_and_none_with_the_usage_status() {
        for verdict in [
            Verdict::Authenticated,
            Verdict::Refused,
            Verdict::Waits(60),
            Verdict::Unavailable,
        ] {
            assert!(
                VERIFY
                    .exits
                    .iter()
                    .any(|exit| exit.status == verdict.code()),
                "{verdict:?}"
            );
            assert_ne!(verdict.code(), COMMAND_LINE.usage, "{verdict:?}");
        }
        assert_eq!(Verdict::Refused.code(), REFUSED.status);
        assert_eq!(Verdict::Waits(60).code(), FAILED.status);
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
        assert_eq!(read.places, ["/etc/systemd/system/atomos-login.service"]);
    }
}
