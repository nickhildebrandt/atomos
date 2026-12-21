// SPDX-License-Identifier: Apache-2.0

//! `atomos-login`: the login daemon of the atomos Desktop (roadmap M22.16).
//!
//! `atomos-login --socket PATH --failures PATH` serves `io.atomos.Login`
//! on the Unix socket `PATH`, which it binds, readable and writable by
//! every account -- whom it answers is decided per connection, by the
//! kernel's word on the process at the other end -- and keeps the
//! machine's failed attempts in the file `--failures` names. Its unit
//! names both: the socket in its runtime directory, the file in its state
//! directory. It reads the persons from `/etc/passwd`, authenticates
//! through `/etc/pam.d/atomos-login`, and asks systemd on the system bus
//! to start a person's session. It runs until SIGTERM or SIGINT, then
//! ends with 0.
//!
//! It runs as a service account of its own, a member of `shadow` so that
//! `pam_unix` reads the passwords' hashes itself: no root, no capability,
//! and no helper with set-group-id bits (`unix_chkpwd`, which
//! `NoNewPrivileges` would void anyway).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use atomos_dbus::address::SYSTEM_BUS;
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_login::lockout::{Lockout, Unread};
use atomos_login::say;
use atomos_login::server::{self, Daemon};
use atomos_login::session::Systemd as Sessions;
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

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    socket: PathBuf,
    failures: PathBuf,
}

/// Why the daemon did not start or stopped.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// The command line, not as it is to be.
    #[error("usage: atomos-login --socket PATH --failures PATH")]
    Usage,
    /// The signals could not be blocked or waited for.
    #[error("the signals that end the daemon could not be blocked")]
    Signals(#[source] atomos_syscall_process::Errno),
    /// The thread that serves the socket could not be made.
    #[error("the thread that serves the socket could not be made")]
    Spawn(#[source] std::io::Error),
    /// The socket could not be bound.
    #[error("the socket {path} could not be bound")]
    Bind {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// The command line read.
fn asked(arguments: &[String]) -> Result<Asked, Error> {
    match arguments {
        [socket_flag, socket, failures_flag, failures]
            if socket_flag == "--socket" && failures_flag == "--failures" =>
        {
            Ok(Asked {
                socket: PathBuf::from(socket),
                failures: PathBuf::from(failures),
            })
        }
        _ => Err(Error::Usage),
    }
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

/// The daemon, served until SIGTERM or SIGINT.
fn run(asked: &Asked) -> Result<(), Error> {
    // Blocked before any thread starts, so that every thread inherits the
    // mask and the signal waits for the main thread.
    let ending = SignalSet::of(&[Signal::TERM, Signal::INT]).map_err(Error::Signals)?;
    process::block_signals(&ending).map_err(Error::Signals)?;
    let listener = bound(&asked.socket)?;
    let (lockout, unread) = Lockout::open(&asked.failures, now());
    match unread {
        None => {}
        Some(Unread::Rewritten) => say!(
            Priority::Warning,
            "the failed attempts in {} could not be read: locked out for the window, \
             and written anew so",
            asked.failures.display()
        ),
        Some(Unread::Unwritten(unkept)) => say!(
            Priority::Error,
            "the failed attempts in {} could not be read: locked out for the window; {}",
            asked.failures.display(),
            atomos_error::said(&unkept)
        ),
    }
    let hush = server::Hush::default();
    let daemon = Arc::new(Daemon {
        passwd: PathBuf::from(PASSWD),
        confdir: None,
        lockout: Mutex::new(lockout),
        sessions: Box::new(Sessions {
            address: SYSTEM_BUS.to_owned(),
        }),
        clock: now,
        answer_within: ANSWER_WITHIN,
        step_within: STEP_WITHIN,
        identify: Box::new(move |stream, people, greeter| {
            server::identified(stream, people, greeter, &Roots::machine(), &hush)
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
        "serving io.atomos.Login on {}",
        asked.socket.display()
    );
    // Ready once the socket is bound and served, and not before: the
    // greeter's unit is ordered after this one, and connects at once.
    Systemd::of_the_process().tell("READY=1");
    let signal = process::sigwait(&ending).map_err(Error::Signals)?;
    say!(Priority::Info, "ending on signal {}", signal.as_raw());
    Ok(())
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&arguments) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    match asked(&arguments).and_then(|asked| run(&asked)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say!(Priority::Error, "{}", atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}
