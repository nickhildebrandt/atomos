// SPDX-License-Identifier: Apache-2.0

//! The program: `atomos-clipboard-history`, with no argument but
//! `--version`, started by its own unit in the person's session slice
//! (`atomos-clipboard-history.service`), which the compositor grants the
//! clipboard history's role by.
//!
//! Before it reads anything copied it makes itself not dumpable
//! (`PR_SET_DUMPABLE`): no core of its memory -- the text it keeps -- is
//! written when it crashes, and no process of the person's may read its
//! memory or trace it; its unit lets none of its memory be swapped out
//! either, so that what was copied is held in memory alone
//! (D-20261224-1413-13: "held in memory"). Not before the compositor has
//! taken its connection: the compositor grants the role by the unit of
//! the process that connects, read from `/proc/<pid>/cgroup` as it takes
//! the connection, and its own unit shows it only the processes it may
//! trace (`ProtectProc=invisible`), which a process not dumpable is not --
//! so a holder undumpable from its start is served as a public client,
//! shown no data-control, and ends. Until the first round trip is
//! answered, which [`Holder::new`] makes, the holder holds nothing.
//!
//! That moment of being dumpable is safe only because of the machine's
//! `kernel.yama.ptrace_scope` (its hardening's `ptrace` row), 1 where a
//! desktop session is configured (Q-577): a process attaches only to what
//! it started, or to what runs in a user namespace it holds
//! `CAP_SYS_PTRACE` in, and PID 1 starts the holder in the machine's user
//! namespace, no process of the person's -- so nothing of hers may attach
//! to it or open its memory, dumpable or not, in the moment before. It
//! holds only with that setting: under scope 0 a process of the person's
//! could attach in that moment and stay.

use std::convert::Infallible;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::message::clipboard_history::{
    CLIPBOARD_HISTORY_KEEPING, CLIPBOARD_HISTORY_NOT_SERVED,
};
use atomos_terminal_text::Foreign;
use wayland_client::Connection;

use crate::holder::{Error, Holder};

/// The program's name, as `--version` says it.
pub const PROGRAM: &str = "atomos-clipboard-history";

atomos_error::error! {
    /// Why the program did not run.
    #[derive(Debug)]
    pub enum Refused {
        /// It was given arguments, which it takes none of.
        #[error("usage: {PROGRAM} takes no argument but --version")]
        Usage,
        /// It could not make itself undumpable, and keeps nothing so.
        #[error("the process could not be made undumpable, so it keeps nothing")]
        Dumpable(#[source] atomos_syscall_process::Errno),
        /// The environment names no compositor's socket: `WAYLAND_DISPLAY`
        /// is unset, or empty.
        #[error(
            "the environment names no compositor's socket: WAYLAND_DISPLAY is unset or empty; \
             {UNIT}"
        )]
        Unnamed,
        /// The compositor's socket is named by a name alone, and
        /// `XDG_RUNTIME_DIR`, the directory it is in, is unset or names no
        /// absolute one.
        #[error(
            "the compositor's socket {} is a name alone, and XDG_RUNTIME_DIR, the directory it \
             is in, {}; {UNIT}",
            quoted(socket),
            unplaced(runtime.as_deref())
        )]
        Placeless {
            /// The socket's name.
            socket: PathBuf,
            /// `XDG_RUNTIME_DIR`'s value, where it is set.
            runtime: Option<PathBuf>,
        },
        /// The compositor's socket could not be connected to: the system's
        /// reason beneath.
        #[error(
            "the compositor's socket {} could not be connected to -- the session's compositor \
             listens on it while it runs, and the program's unit starts it again after a wait",
            quoted(socket)
        )]
        Unconnected {
            /// The socket's path.
            socket: PathBuf,
            /// Why not.
            #[source]
            cause: std::io::Error,
        },
        /// The holder could not run.
        #[error(transparent)]
        Holder(#[from] Error),
    }
}

/// Runs the program with the process's arguments; its exit code.
pub fn run() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, PROGRAM) {
        return ExitCode::from(status);
    }
    let Err(refused) = served(&arguments, connected);
    atomos_journal::say(
        Priority::Error,
        &CLIPBOARD_HISTORY_NOT_SERVED,
        atomos_error::said(&refused),
    );
    ExitCode::FAILURE
}

/// Where the environment's names come from, which a refusal of them says
/// (§6, every refusal says what can be done).
const UNIT: &str = "the program runs as its unit in a person's session, which names it";

/// `path` as a person reads a path the environment named (§6b).
fn quoted(path: &Path) -> String {
    Foreign::new(path.as_os_str().as_bytes()).quoted()
}

/// What `runtime`, `XDG_RUNTIME_DIR`'s value where it is set, is that a
/// socket's name finds no place in.
fn unplaced(runtime: Option<&Path>) -> String {
    match runtime {
        None => "is unset".to_owned(),
        Some(directory) => format!("names {}, no absolute directory", quoted(directory)),
    }
}

/// The compositor's socket the environment names: `display`,
/// `WAYLAND_DISPLAY`'s value, a path, or a name in `runtime`,
/// `XDG_RUNTIME_DIR`'s -- as libwayland's `wl_display_connect` finds it
/// where `WAYLAND_SOCKET` hands it no connection and `WAYLAND_DISPLAY` is
/// set, which this program's unit sets and hands none. Where it is unset,
/// libwayland takes `wayland-0`; this program says so instead.
///
/// # Errors
///
/// [`Refused::Unnamed`] where `display` names nothing,
/// [`Refused::Placeless`] where it is a name and `runtime` names no
/// absolute directory.
fn socket(display: Option<OsString>, runtime: Option<OsString>) -> Result<PathBuf, Refused> {
    let socket = display
        .filter(|display| !display.is_empty())
        .map(PathBuf::from)
        .ok_or(Refused::Unnamed)?;
    if socket.is_absolute() {
        return Ok(socket);
    }
    match runtime.map(PathBuf::from) {
        Some(directory) if directory.is_absolute() => Ok(directory.join(socket)),
        runtime => Err(Refused::Placeless { socket, runtime }),
    }
}

/// A connection to the compositor's socket the process's environment
/// names ([`socket`]).
///
/// # Errors
///
/// As [`socket`]; [`Refused::Unconnected`] with the system's reason where
/// the socket takes no connection.
fn connected() -> Result<UnixStream, Refused> {
    let socket = socket(
        std::env::var_os("WAYLAND_DISPLAY"),
        std::env::var_os("XDG_RUNTIME_DIR"),
    )?;
    UnixStream::connect(&socket).map_err(|cause| Refused::Unconnected { socket, cause })
}

/// The holder served on the compositor's socket `connect` connects to --
/// the one the environment names, as [`run`] has it --, the process made
/// undumpable once the compositor has taken the connection and before
/// anything copied is read, until it cannot go on.
///
/// # Errors
///
/// [`Refused`] for arguments, a socket not named or not connected to, a
/// process that stays dumpable, or a holder that cannot start or stops:
/// the only way it returns.
pub fn served(
    arguments: &[String],
    connect: impl FnOnce() -> Result<UnixStream, Refused>,
) -> Result<Infallible, Refused> {
    if !arguments.is_empty() {
        return Err(Refused::Usage);
    }
    let connection = Connection::from_socket(connect()?).or(Err(Error::Connection))?;
    // The round trip of `new` answered: the compositor has judged the
    // connection by the process's unit, and nothing copied is read yet.
    let mut holder = Holder::new(connection)?;
    atomos_syscall::process::set_dumpable(false).map_err(Refused::Dumpable)?;
    atomos_journal::say(
        Priority::Info,
        &CLIPBOARD_HISTORY_KEEPING,
        "keeps what is copied after its program closes",
    );
    let Err(stopped) = holder.run();
    Err(Refused::Holder(stopped))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::{Refused, socket};

    /// The compositor's socket is found as libwayland finds it: a path as
    /// it is, a name in the runtime directory; none named, or a name with
    /// no absolute directory, refused and said. Technique: equivalence
    /// partitioning of the two variables. Oracle: `wl_display_connect(3)`'s
    /// rule, and the sentences written out.
    #[test]
    fn the_socket_is_the_path_named_or_the_name_in_the_runtime_directory() {
        let os = |text: &str| Some(OsString::from(text));
        assert_eq!(
            socket(os("/run/x/wayland-1"), None).ok(),
            Some(PathBuf::from("/run/x/wayland-1"))
        );
        assert_eq!(
            socket(os("wayland-1"), os("/run/user/1000")).ok(),
            Some(PathBuf::from("/run/user/1000/wayland-1"))
        );
        for (display, runtime, said) in [
            (
                None,
                os("/run/user/1000"),
                "the environment names no compositor's socket: WAYLAND_DISPLAY is unset or \
                 empty; the program runs as its unit in a person's session, which names it",
            ),
            (
                os(""),
                None,
                "the environment names no compositor's socket: WAYLAND_DISPLAY is unset or \
                 empty; the program runs as its unit in a person's session, which names it",
            ),
            (
                os("wayland-1"),
                os("relative"),
                "the compositor's socket \"wayland-1\" is a name alone, and XDG_RUNTIME_DIR, the \
                 directory it is in, names \"relative\", no absolute directory; the program runs \
                 as its unit in a person's session, which names it",
            ),
            (
                os("way\u{1b}land"),
                None,
                "the compositor's socket \"way\\x1bland\" is a name alone, and XDG_RUNTIME_DIR, \
                 the directory it is in, is unset; the program runs as its unit in a person's \
                 session, which names it",
            ),
        ] {
            let refused = socket(display, runtime).expect_err("no socket");
            assert!(
                matches!(refused, Refused::Unnamed | Refused::Placeless { .. }),
                "{refused:?}"
            );
            assert_eq!(atomos_error::said(&refused), said);
        }
        let unconnected = Refused::Unconnected {
            socket: PathBuf::from("/run/user/1000/wayland-1"),
            cause: std::io::Error::from_raw_os_error(111),
        };
        assert_eq!(
            atomos_error::said(&unconnected),
            "the compositor's socket \"/run/user/1000/wayland-1\" could not be connected to -- \
             the session's compositor listens on it while it runs, and the program's unit \
             starts it again after a wait: Connection refused (os error 111)"
        );
    }
}
