// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter's command line, `atomos-greeter --login-socket=PATH
//! [--automatic-login-failed]`, read
//! by its tree in `atomos-arguments`' model before anything else it does
//! (the owner, 2026-12-23, D-20261223-0659-4), so that `--help` and
//! `--version` are answered as every program of atomos answers them and
//! any other word is refused in GNU's words with the usage status. Its
//! unit starts it with the login daemon's socket (`atomos-modules`'
//! desktop, `atomos-greeter.service`); a path that is no absolute one is
//! the program's to refuse, as a connection it cannot make
//! ([`crate::program`]).

use atomos_arguments::{
    Argument, Command, Exit, FAILURE, Flag, Kind, Program, Relation, SUCCESS, USAGE,
};

/// The greeter's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 69, `EX_UNAVAILABLE`: no connection to the login daemon, or one lost.
pub static UNAVAILABLE: Exit = Exit {
    status: 69,
    meaning: "unavailable: no connection to the login daemon, or it was lost",
};

/// 70, `EX_SOFTWARE`: the toolkit could not start.
pub static SOFTWARE: Exit = Exit {
    status: 70,
    meaning: "software: the toolkit could not start",
};

/// What the greeter ends with: ended as asked -- the person's session
/// started, its unit stopped --; failed, its help or its version not
/// written; its command line refused; no connection to the daemon; or no
/// toolkit.
static EXITS: [&Exit; 5] = [&SUCCESS, &FAILURE, &USAGE, &UNAVAILABLE, &SOFTWARE];

/// `--login-socket=PATH`: the login daemon's socket, the one option the
/// greeter needs.
pub static LOGIN_SOCKET: Flag = Flag::long(
    "login-socket",
    "the login daemon's socket, an absolute path",
)
.takes(Argument::new("PATH", Kind::Path));

/// `--automatic-login-failed`: the machine's automatic login failed for
/// good, which the list of people then says. The unit of a machine that
/// logs its person in as it starts gives it: the login screen starts there
/// only once her session failed for good (`atomos-modules`' desktop).
pub static AUTOMATIC_LOGIN_FAILED: Flag = Flag::long(
    "automatic-login-failed",
    "say on the list of people that the machine's automatic login failed",
);

/// The program.
static ROOT: Command = Command {
    description: "Shows the login screen: the people of the machine and the prompt of the \
                  one chosen, asking the login daemon on the connection it makes to the \
                  socket --login-socket names, as the one client of the compositor in greeter \
                  mode. Its unit starts it, and starts it again where it ends unavailable; \
                  what it says goes to the journal.",
    flags: &[&LOGIN_SOCKET, &AUTOMATIC_LOGIN_FAILED],
    relations: &[Relation::AtLeastOne(&[&LOGIN_SOCKET])],
    exits: &EXITS,
    ..Command::named("atomos-greeter", "Show the login screen")
};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{AUTOMATIC_LOGIN_FAILED, COMMAND_LINE, LOGIN_SOCKET};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the socket as its
    /// unit names it, in either spelling. Oracle: specification
    /// (`getopt_long`; the unit's start line, `atomos-modules`' desktop).
    #[test]
    fn it_runs_with_the_login_daemon_s_socket() {
        for words in [
            &["--login-socket", "/run/atomos-login/de.ts13.atomos.Login"][..],
            &["--login-socket=/run/atomos-login/de.ts13.atomos.Login"][..],
        ] {
            let ran = started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(
                ran.value::<PathBuf>(&LOGIN_SOCKET).ok().flatten(),
                Some(PathBuf::from("/run/atomos-login/de.ts13.atomos.Login")),
                "{words:?}"
            );
        }
    }

    /// Verifies: REQ-ARG-17, M22.17. Technique: partition -- the socket
    /// alone and with the word of the automatic login that failed, as the
    /// unit of a machine that logs its person in names it. Oracle:
    /// specification (the unit's start line, `atomos-modules`' desktop).
    #[test]
    fn it_is_told_where_the_automatic_login_failed() {
        for (words, told) in [
            (&["--login-socket", "/run/a"][..], false),
            (
                &["--login-socket", "/run/a", "--automatic-login-failed"][..],
                true,
            ),
        ] {
            let ran = started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(ran.flag(&AUTOMATIC_LOGIN_FAILED), told, "{words:?}");
            assert_eq!(
                crate::program::told(&ran),
                told.then_some(atomos_greeter_model::text::AUTOMATIC_LOGIN_FAILED),
                "{words:?}"
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, the option
    /// without its path, an option it does not know, an operand. Oracle:
    /// specification (the socket is required; GNU's refusals).
    #[test]
    fn every_other_command_line_is_refused() {
        let refused = |words: &[&str]| {
            started(&COMMAND_LINE, words)
                .err()
                .map(|why| why.to_string())
        };
        assert!(refused(&[]).is_some());
        assert!(refused(&["--login-socket"]).is_some());
        assert_eq!(
            refused(&["--socket", "/run/a"]).as_deref(),
            Some(
                "atomos-greeter [\"--socket\", \"/run/a\"] is refused by its tree: unrecognized \
                 option '--socket'"
            )
        );
        assert!(refused(&["--login-socket", "/run/a", "greet"]).is_some());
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
        assert_eq!(read.places, ["/etc/systemd/system/atomos-greeter.service"]);
    }
}
