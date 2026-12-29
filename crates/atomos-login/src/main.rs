// SPDX-License-Identifier: Apache-2.0

//! `atomos-login`: the login daemon of the atomos Desktop (roadmap M22.16).
//!
//! `atomos-login --attempts PATH` serves `de.ts13.atomos.Login` on the Unix
//! socket systemd hands it, its socket unit's
//! (`atomos_login::protocol::SOCKET_UNIT`), which listens open to every
//! account -- whom it answers is decided per connection, by the kernel's
//! word on the process at the other end --; it binds nothing itself, and
//! started without the socket it ends. It keeps every account's failed
//! attempts in the file `--attempts` names, which its unit names in its
//! state directory. It reads the persons from `/etc/passwd`, authenticates
//! through `/etc/pam.d/atomos-login`, and asks systemd on the system bus
//! to start a person's session. It runs until SIGTERM or SIGINT, then
//! ends with 0.
//!
//! `atomos-login verify --socket PATH` is the program `pam_exec` runs for
//! every other service that asks a person's password (decision 0270): the
//! password on standard input, the account in `PAM_USER`, the daemon on
//! `PATH` asked to judge it, and 0 only where it was right (the library's
//! `verify`).
//!
//! It runs as a service account of its own, a member of `shadow` so that
//! `pam_unix`'s helper, `unix_chkpwd`, which it starts for the account
//! asked, reads the passwords' hashes through the daemon's own group: no
//! root, no capability, and no set-group-ID bit, which no file of an image
//! carries (decision 0325) and `NoNewPrivileges` would void anyway.

#![forbid(unsafe_code)]

use std::io::Read as _;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use atomos_dbus::address::SYSTEM_BUS;
use atomos_journal::message::login::{
    LOGIN_ATTEMPTS_UNREAD, LOGIN_ATTEMPTS_UNREAD_UNWRITTEN, LOGIN_ENDING, LOGIN_NOT_SERVING,
    LOGIN_SERVING,
};
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_journal::{Priority, say};
use atomos_login::caller;
use atomos_login::server::{self, Daemon};
use atomos_login::session::Systemd as Sessions;
use atomos_login::verify;
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::throttle::{Throttle, Unread};
use atomos_peer::Roots;
use atomos_syscall::process::{self, SignalSet};
use atomos_syscall_process::process::Signal;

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

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Asked {
    /// The daemon, served on the socket systemd handed it.
    Serve { attempts: PathBuf },
    /// A password judged by the daemon on the socket, for PAM.
    Verify { socket: PathBuf },
}

/// Why the daemon did not start or stopped.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// The command line, not as it is to be.
    #[error("usage: atomos-login --attempts PATH | atomos-login verify --socket PATH")]
    Usage,
    /// systemd handed not the one socket of `atomos-login.socket`: none
    /// where the daemon was started without its socket unit.
    #[error("it is started by its socket alone, and systemd handed it none")]
    Unhanded,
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

/// The command line read.
fn asked(arguments: &[String]) -> Result<Asked, Error> {
    match arguments {
        [attempts_flag, attempts] if attempts_flag == "--attempts" => Ok(Asked::Serve {
            attempts: PathBuf::from(attempts),
        }),
        [verify, socket_flag, socket] if verify == "verify" && socket_flag == "--socket" => {
            Ok(Asked::Verify {
                socket: PathBuf::from(socket),
            })
        }
        _ => Err(Error::Usage),
    }
}

/// `verify`: the password on standard input judged for `PAM_USER` by the
/// daemon on `socket`, what it says written to standard output; the exit
/// code its verdict's.
#[expect(
    clippy::disallowed_methods,
    reason = "the login helper answers PAM's caller on its standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn verified(socket: &std::path::Path) -> ExitCode {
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
    ExitCode::from(verdict.code())
}

/// The one socket of what systemd handed, `inherited`
/// (`Inherited::one_listening`); none where it handed none or more than
/// one, or where what it handed could not be taken, which is said.
fn handed(
    inherited: Result<atomos_syscall::io::Inherited, atomos_syscall::io::Inheritance>,
) -> Option<UnixListener> {
    match inherited {
        Ok(mut inherited) => inherited.one_listening().map(UnixListener::from),
        Err(error) => {
            say(
                Priority::Error,
                &LOGIN_NOT_SERVING,
                format_args!(
                    "what systemd handed it could not be taken: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }
}

/// The time now, in seconds since the epoch; a clock before 1970 reads as
/// the epoch.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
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
/// SIGTERM or SIGINT, the failed attempts kept in `attempts`.
fn run(listener: Option<UnixListener>, attempts: &std::path::Path) -> Result<(), Error> {
    // Blocked before any thread starts, so that every thread inherits the
    // mask and the signal waits for the main thread.
    let ending = SignalSet::of(&[Signal::TERM, Signal::INT]).map_err(Error::Signals)?;
    process::block_signals(&ending).map_err(Error::Signals)?;
    let listener = listener.ok_or(Error::Unhanded)?;
    let socket = place(&listener);
    let list = Blocklist::common().map_err(Error::List)?;
    let (throttle, unread) = Throttle::open(attempts, now());
    match unread {
        None => {}
        Some(Unread::Rewritten) => say(
            Priority::Warning,
            &LOGIN_ATTEMPTS_UNREAD,
            format_args!(
                "the failed attempts in {} could not be read: every account waits an hour, \
                 and the file is written anew so",
                attempts.display()
            ),
        ),
        Some(Unread::Unwritten(unkept)) => say(
            Priority::Error,
            &LOGIN_ATTEMPTS_UNREAD_UNWRITTEN,
            format_args!(
                "the failed attempts in {} could not be read: every account waits an hour; {}",
                attempts.display(),
                atomos_error::said(&unkept)
            ),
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
                &mut atomos_journal::Process,
            )
        }),
        served: AtomicUsize::new(0),
        running: Arc::default(),
        journal: Mutex::new(Box::new(atomos_journal::Process)),
    });
    std::thread::Builder::new()
        .name("accept".to_owned())
        .spawn(move || server::serve(&listener, &daemon))
        .map_err(Error::Spawn)?;
    say(
        Priority::Info,
        &LOGIN_SERVING,
        format_args!("serving {} on {socket}", atomos_login::protocol::INTERFACE),
    );
    // Ready once the socket handed is served, and not before: a unit
    // ordered after this one finds the daemon answering, not only its
    // socket listening.
    Systemd::of_the_process().tell("READY=1");
    let signal = process::sigwait(&ending).map_err(Error::Signals)?;
    say(
        Priority::Info,
        &LOGIN_ENDING,
        format_args!("ending on signal {}", signal.as_raw()),
    );
    Ok(())
}

fn main() -> ExitCode {
    // What systemd handed, first, on the process's one thread, before any
    // library runs (`take_inherited`): the daemon's socket.
    let inherited = atomos_syscall::io::take_inherited(&[]);
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let served = match asked(&arguments) {
        Ok(Asked::Verify { socket }) => return verified(&socket),
        Ok(Asked::Serve { attempts }) => run(handed(inherited), &attempts),
        Err(error) => Err(error),
    };
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say(
                Priority::Error,
                &LOGIN_NOT_SERVING,
                atomos_error::said(&error),
            );
            ExitCode::FAILURE
        }
    }
}
