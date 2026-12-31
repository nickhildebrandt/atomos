// SPDX-License-Identifier: Apache-2.0

//! The program run as its command line asks ([`crate::command_line`]):
//!
//! - `serve --attempts=PATH --offline=PATH`: the daemon, serving
//!   `de.ts13.atomos.Login` on the Unix socket systemd hands it, its socket
//!   unit's (`atomos-login.socket`, `crate::protocol::SOCKET_UNIT`), which
//!   listens open to every account -- whom it answers is decided per
//!   connection, by the kernel's word on the process at the other end --;
//!   it binds nothing itself, and started without the socket it ends. It
//!   keeps every account's failed sign-ins in the file `--attempts` names
//!   and every account's line of tries at the TPM in the file `--offline`
//!   names ([`crate::offline`]); its unit names both, in the place of
//!   attempts (`atomos_config::state::ATTEMPTS`). At its start it says a
//!   start of the TPM that followed no shutdown. It reads the persons from
//!   `/etc/passwd`, authenticates through `/etc/pam.d/atomos-login`, and
//!   asks systemd on the system bus to start a person's session. It runs
//!   until SIGTERM or SIGINT, then ends with 0.
//! - `verify --socket=PATH`: the program `pam_exec` runs for every other
//!   service that asks a person's password (decision 0270): the password
//!   on standard input, the account in `PAM_USER`, the daemon on `PATH`
//!   asked to judge it, and 0 only where it was right ([`crate::verify`]).

use std::io::Read as _;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use atomos_arguments::Invocation;
use atomos_dbus::address::SYSTEM_BUS;
use atomos_journal::message::login::{
    LOGIN_ATTEMPTS_UNREAD, LOGIN_ATTEMPTS_UNREAD_UNWRITTEN, LOGIN_ENDING, LOGIN_SERVING,
};
use atomos_journal::notify::{Supervisor as _, Systemd, last_words};
use atomos_journal::{Priority, say};
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::throttle::{Throttle, Unread};
use atomos_peer::Roots;
use atomos_syscall::io::{Inheritance, Inherited};
use atomos_syscall::process::{self, SignalSet};
use atomos_syscall_process::process::Signal;

use crate::command_line::{ATTEMPTS, COMMAND_LINE, OFFLINE, SERVE, SOCKET, VERIFY};
use crate::offline::Offline;
use crate::places::Places;
use crate::server::{self, Daemon};
use crate::session::Systemd as Sessions;
use crate::{caller, journal, store_key, verify};

/// The accounts.
const PASSWD: &str = "/etc/passwd";

/// How long a person's answer to a prompt is waited for: typing a new
/// password twice included.
const ANSWER_WITHIN: Duration = Duration::from_secs(120);

/// How long PAM's next step is waited for: `pam_unix`'s delay after a
/// failure is two seconds; a module that takes this long fails closed.
const STEP_WITHIN: Duration = Duration::from_secs(30);

/// How long a connection may say nothing while an authentication is under
/// way: longer than a person is given to answer and PAM to judge it, 150 s
/// (REQ-LOGIN-49).
const SILENT_WITHIN: Duration =
    Duration::from_secs(ANSWER_WITHIN.as_secs() + STEP_WITHIN.as_secs());

/// How long `verify` waits for each of the daemon's replies: longer than
/// the daemon waits for PAM's step, so that the daemon's own verdict --
/// `Unavailable` where the step did not come -- is the one said, never a
/// race between the two.
const VERIFY_WITHIN: Duration = Duration::from_secs(STEP_WITHIN.as_secs() + 10);

/// Why the daemon did not start or stopped.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// systemd handed not the one socket of `atomos-login.socket`: none
    /// where the daemon was started without its socket unit.
    #[error("it is started by its socket alone, and systemd handed it none")]
    Unhanded,
    /// The socket systemd handed could not be made not to wait, as the
    /// loop that serves it takes it.
    #[error("the socket systemd handed it could not be made not to wait")]
    Waiting(#[source] std::io::Error),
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
}

/// `verify`: the password on standard input judged for `PAM_USER` by the
/// daemon on `socket`, what it says written to standard output; the exit
/// code its verdict's.
#[expect(
    clippy::disallowed_methods,
    reason = "the login helper answers PAM's caller on its standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn verified(socket: &std::path::Path) -> u8 {
    // One byte more than is ever a password, read through standard input's
    // own descriptor straight into secret memory: no buffer of the standard
    // library's in ordinary memory holds it on its way, and a buffer that
    // grows copies it into its new room and wipes the old.
    let longest = verify::LONGEST_WRITTEN + 1;
    let account = std::env::var("PAM_USER").ok();
    let read = atomos_secret::standard_input()
        .and_then(|input| atomos_secret::whole(&mut input.take(longest as u64), longest));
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

/// The one socket of what systemd handed, `inherited`
/// (`Inherited::one_listening`); none where it handed none or more than
/// one, or where what it handed could not be taken, which is said.
fn handed(inherited: Result<Inherited, Inheritance>) -> Option<UnixListener> {
    match inherited {
        Ok(mut inherited) => inherited.one_listening().map(UnixListener::from),
        Err(error) => {
            journal::not_serving(format_args!(
                "what systemd handed it could not be taken: {}",
                atomos_error::said(&error)
            ));
            None
        }
    }
}

/// What was kept in `path`, `opened` as of now: where its file could not
/// be read, said -- every account waits an hour.
fn opened<T>(
    path: &std::path::Path,
    opened: fn(&std::path::Path, u64) -> (T, Option<Unread>),
) -> T {
    let (kept, unread) = opened(path, now());
    match unread {
        None => {}
        Some(Unread::Rewritten) => say(
            Priority::Warning,
            &LOGIN_ATTEMPTS_UNREAD,
            "the failed attempts' file could not be read: every account waits an hour, and the \
             file is written anew so",
        ),
        Some(Unread::Unwritten(unkept)) => say(
            Priority::Error,
            &LOGIN_ATTEMPTS_UNREAD_UNWRITTEN,
            format_args!(
                "the failed attempts' file could not be read: every account waits an hour; {}",
                atomos_error::said(&unkept)
            ),
        ),
    }
    kept
}

/// Where `listener` listens, as the kernel says it: its path, or a word
/// for a socket that has none.
fn place(listener: &UnixListener) -> String {
    listener
        .local_addr()
        .ok()
        .and_then(|address| address.as_pathname().map(|path| path.display().to_string()))
        .unwrap_or_else(|| "a socket with no path".to_owned())
}

/// The daemon, served on `listener`, the socket systemd handed it, until
/// SIGTERM or SIGINT, the failed sign-ins kept in `attempts` and the tries
/// at the TPM in `offline`.
fn daemon(
    listener: Option<UnixListener>,
    attempts: &std::path::Path,
    offline: &std::path::Path,
) -> Result<(), Error> {
    // Blocked before any thread starts, so that every thread inherits the
    // mask and the signal waits for the main thread.
    let ending = SignalSet::of(&[Signal::TERM, Signal::INT]).map_err(Error::Signals)?;
    process::block_signals(&ending).map_err(Error::Signals)?;
    let listener = listener.ok_or(Error::Unhanded)?;
    // Made not to wait, as its loop takes it (`server::serve`): systemd
    // hands its socket waiting.
    listener.set_nonblocking(true).map_err(Error::Waiting)?;
    let socket = place(&listener);
    let list = Blocklist::common().map_err(Error::List)?;
    let throttle = opened(attempts, Throttle::open);
    let offline = opened(offline, Offline::open);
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
        store_keys: store_key::Keys::new(
            PathBuf::from(store_key::DIRECTORY),
            offline,
            Box::new(store_key::Machine {
                device: atomos_cryptography::tpm::Device::Kernel,
                cost: atomos_cryptography::password::Cost::DEFAULT,
            }),
        ),
        stores: Box::new(store_key::Stores {
            address: SYSTEM_BUS.to_owned(),
            roots: Roots::machine(),
            within: STEP_WITHIN,
        }),
        answer_within: ANSWER_WITHIN,
        step_within: STEP_WITHIN,
        silent_within: SILENT_WITHIN,
        identify: Box::new(move |stream, people, greeter| {
            server::identified(
                stream,
                people,
                greeter,
                (&Roots::machine(), caller::ROOT),
                &hush,
                &mut atomos_journal::Process,
            )
        }),
        served: Places::new(),
        running: Arc::new(Places::new()),
        journal: Mutex::new(Box::new(atomos_journal::Process)),
    });
    server::started(&daemon);
    let served = socket;
    std::thread::Builder::new()
        .name("accept".to_owned())
        .spawn(move || {
            // The loop returns only where it failed: the daemon, which
            // answers nobody without its socket, ends, and its unit says so.
            let failed = server::serve(listener, &served, &daemon);
            journal::not_serving(format_args!(
                "the login socket is served no more: {}",
                atomos_error::said(&failed)
            ));
            std::process::exit(1);
        })
        .map_err(Error::Spawn)?;
    say(
        Priority::Info,
        &LOGIN_SERVING,
        format_args!("serving {} on the login socket", crate::protocol::INTERFACE),
    );
    // Ready once the socket handed is served, and not before: a unit
    // ordered after this one finds the daemon answering, not only its
    // socket listening.
    let mut systemd = Systemd::of_the_process();
    systemd.tell("READY=1");
    let signal = process::sigwait(&ending).map_err(Error::Signals)?;
    ended_by(&mut systemd, signal);
    Ok(())
}

/// The daemon's last words once `signal` ended it, told after its stop told
/// `systemd`: they go by its stream and keep its unit, though it ends right
/// after (decision 0256 §1).
fn ended_by(systemd: &mut Systemd, signal: Signal) {
    last_words(systemd, || {
        say(
            Priority::Info,
            &LOGIN_ENDING,
            format_args!("ending on signal {}", signal.as_raw()),
        );
    });
}

/// The program run as `invocation`, its command line as its tree read it,
/// asks, on what systemd handed it, `inherited` (`take_inherited`):
/// `verify`, its verdict's code; `serve`, 0 where the daemon ended at a
/// signal and 1, said, where it could not serve -- handed not the one
/// socket among them. An invocation of neither, or without the paths the
/// tree requires, which the tree never gives, ends with the usage status.
#[must_use]
pub fn run(invocation: &Invocation, inherited: Result<Inherited, Inheritance>) -> u8 {
    let command = invocation.command();
    let socket = invocation.value::<PathBuf>(&SOCKET).ok().flatten();
    let attempts = invocation.value::<PathBuf>(&ATTEMPTS).ok().flatten();
    let offline = invocation.value::<PathBuf>(&OFFLINE).ok().flatten();
    match (socket, attempts, offline) {
        (Some(socket), _, _) if std::ptr::eq(command, &raw const VERIFY) => verified(&socket),
        (_, Some(attempts), Some(offline)) if std::ptr::eq(command, &raw const SERVE) => {
            match daemon(handed(inherited), &attempts, &offline) {
                Ok(()) => atomos_arguments::SUCCESS.status,
                Err(error) => {
                    // Its last words, whether it served or not (decision
                    // 0256 §1).
                    last_words(&mut Systemd::of_the_process(), || {
                        journal::not_serving(atomos_error::said(&error));
                    });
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
        assert_eq!(
            super::run(&invocation, atomos_syscall::io::take_inherited(&[])),
            2
        );
    }
}
