// SPDX-License-Identifier: Apache-2.0

//! The program run as its command line asks ([`crate::command_line`]):
//!
//! - `serve --socket=PATH --attempts=PATH`: the daemon, serving
//!   `de.ts13.atomos.Login` on the Unix socket `PATH`, which it binds,
//!   readable and writable by every account -- whom it answers is decided
//!   per connection, by the kernel's word on the process at the other
//!   end -- and keeping every account's failed attempts in the file
//!   `--attempts` names. Its unit names both: the socket in its runtime
//!   directory, the file in its state directory. It reads the persons from
//!   `/etc/passwd`, authenticates through `/etc/pam.d/atomos-login`, and
//!   asks systemd on the system bus to start a person's session. It runs
//!   until SIGTERM or SIGINT, then ends with 0.
//! - `verify --socket=PATH`: the program `pam_exec` runs for every other
//!   service that asks a person's password (decision 0270): the password
//!   on standard input, the account in `PAM_USER`, the daemon on `PATH`
//!   asked to judge it, and 0 only where it was right ([`crate::verify`]).

use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use atomos_arguments::Invocation;
use atomos_dbus::address::SYSTEM_BUS;
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::throttle::{Throttle, Unread};
use atomos_peer::Roots;
use atomos_syscall::process::{self, SignalSet};
use atomos_syscall_process::process::Signal;

use crate::command_line::{ATTEMPTS, COMMAND_LINE, SERVE, SOCKET, VERIFY};
use crate::server::{self, Daemon};
use crate::session::Systemd as Sessions;
use crate::{caller, say, verify};

/// The accounts.
const PASSWD: &str = "/etc/passwd";

/// How long a person's answer to a prompt is waited for: typing a new
/// password twice included.
const ANSWER_WITHIN: Duration = Duration::from_secs(120);

/// How long PAM's next step is waited for: `pam_unix`'s delay after a
/// failure is two seconds; a module that takes this long fails closed.
const STEP_WITHIN: Duration = Duration::from_secs(30);

/// How long `verify` waits for each of the daemon's replies: longer than
/// the daemon waits for PAM's step, so that the daemon's own verdict --
/// `Unavailable` where the step did not come -- is the one said, never a
/// race between the two.
const VERIFY_WITHIN: Duration = Duration::from_secs(STEP_WITHIN.as_secs() + 10);

/// Why the daemon did not start or stopped.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// The list of compromised passwords every machine carries does not
    /// read.
    #[error("the list of compromised passwords this release ships does not read")]
    List(#[source] atomos_password_policy::blocklist::Unreadable),
    /// The signals could not be blocked or waited for.
    #[error("the signals that end the daemon could not be blocked")]
    Signals(#[source] atomos_syscall_process::Errno),
    /// The thread that serves the socket could not be made.
    #[error("the thread that serves the socket could not be made")]
    Spawn(#[source] std::io::Error),
    /// The socket could not be bound.
    #[error("the socket {path} could not be bound")]
    Bind {
        /// The socket's path.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// `verify`: the password on standard input judged for `PAM_USER` by the
/// daemon on `socket`, what it says written to standard output; the exit
/// code its verdict's.
#[expect(
    clippy::disallowed_methods,
    reason = "the login helper answers PAM's caller on its standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn verified(socket: &std::path::Path) -> u8 {
    // One byte more than is ever a password, read into a buffer made once
    // at that bound: never moved, so no copy of the password is left behind.
    let longest = verify::LONGEST_WRITTEN + 1;
    let account = std::env::var("PAM_USER").ok();
    let read = atomos_secret::whole(&mut std::io::stdin().take(longest as u64), longest);
    let verdict = match (account, read) {
        (Some(account), Ok(written)) => match verify::password(&written) {
            Some(password) => verify::verify(
                socket,
                &account,
                &password,
                VERIFY_WITHIN,
                &mut std::io::stdout(),
            ),
            None => verify::Verdict::Refused,
        },
        _ => verify::Verdict::Unavailable,
    };
    verdict.code()
}

/// The time now, in seconds since the epoch; a clock before 1970 reads as
/// the epoch.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The socket bound, open to every account: a stale one of an earlier run
/// taken away first.
fn bound(path: &PathBuf) -> Result<UnixListener, Error> {
    let failed = |source| Error::Bind {
        path: path.clone(),
        source,
    };
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(failed(error)),
        _ => {}
    }
    let listener = UnixListener::bind(path).map_err(failed)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666)).map_err(failed)?;
    Ok(listener)
}

/// The daemon, served on `socket` until SIGTERM or SIGINT, the failed
/// attempts kept in `attempts`.
fn daemon(socket: &PathBuf, attempts: &std::path::Path) -> Result<(), Error> {
    // Blocked before any thread starts, so that every thread inherits the
    // mask and the signal waits for the main thread.
    let ending = SignalSet::of(&[Signal::TERM, Signal::INT]).map_err(Error::Signals)?;
    process::block_signals(&ending).map_err(Error::Signals)?;
    let list = Blocklist::common().map_err(Error::List)?;
    let listener = bound(socket)?;
    let (throttle, unread) = Throttle::open(attempts, now());
    match unread {
        None => {}
        Some(Unread::Rewritten) => say!(
            Priority::Warning,
            "the failed attempts in {} could not be read: every account waits an hour, \
             and the file is written anew so",
            attempts.display()
        ),
        Some(Unread::Unwritten(unkept)) => say!(
            Priority::Error,
            "the failed attempts in {} could not be read: every account waits an hour; {}",
            attempts.display(),
            atomos_error::said(&unkept)
        ),
    }
    let hush = server::Hush::default();
    let daemon = Arc::new(Daemon {
        passwd: PathBuf::from(PASSWD),
        confdir: None,
        throttle: Mutex::new(throttle),
        list,
        sessions: Box::new(Sessions {
            address: SYSTEM_BUS.to_owned(),
        }),
        clock: now,
        answer_within: ANSWER_WITHIN,
        step_within: STEP_WITHIN,
        identify: Box::new(move |stream, people, greeter| {
            server::identified(
                stream,
                people,
                greeter,
                (&Roots::machine(), caller::ROOT),
                &hush,
            )
        }),
        served: AtomicUsize::new(0),
        running: Arc::default(),
    });
    std::thread::Builder::new()
        .name("accept".to_owned())
        .spawn(move || server::serve(&listener, &daemon))
        .map_err(Error::Spawn)?;
    say!(
        Priority::Info,
        "serving {} on {}",
        crate::protocol::INTERFACE,
        socket.display()
    );
    // Ready once the socket is bound and served, and not before: the
    // greeter's unit is ordered after this one, and connects at once.
    Systemd::of_the_process().tell("READY=1");
    let signal = process::sigwait(&ending).map_err(Error::Signals)?;
    say!(Priority::Info, "ending on signal {}", signal.as_raw());
    Ok(())
}

/// The program run as `invocation`, its command line as its tree read it,
/// asks: `verify`, its verdict's code; `serve`, 0 where the daemon ended at
/// a signal and 1, said, where it could not serve. An invocation of
/// neither, or without the paths the tree requires, which the tree never
/// gives, ends with the usage status.
#[must_use]
pub fn run(invocation: &Invocation) -> u8 {
    let command = invocation.command();
    let socket = invocation.value::<PathBuf>(&SOCKET).ok().flatten();
    let attempts = invocation.value::<PathBuf>(&ATTEMPTS).ok().flatten();
    match (socket, attempts) {
        (Some(socket), _) if std::ptr::eq(command, &raw const VERIFY) => verified(&socket),
        (Some(socket), Some(attempts)) if std::ptr::eq(command, &raw const SERVE) => {
            match daemon(&socket, &attempts) {
                Ok(()) => atomos_arguments::SUCCESS.status,
                Err(error) => {
                    say!(Priority::Error, "{}", atomos_error::said(&error));
                    atomos_arguments::FAILURE.status
                }
            }
        }
        _ => COMMAND_LINE.usage,
    }
}

#[cfg(test)]
mod tests {
    use atomos_arguments::Invocation;

    use crate::command_line::COMMAND_LINE;

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of no
    /// command, which only a hand-made invocation is. Oracle:
    /// specification (the tree's usage status; nothing bound, nothing
    /// asked).
    #[test]
    fn an_invocation_of_no_command_ends_with_the_usage_status() {
        let invocation = Invocation {
            path: vec![COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(super::run(&invocation), 2);
    }
}
