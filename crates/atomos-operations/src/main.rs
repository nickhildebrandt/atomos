// SPDX-License-Identifier: Apache-2.0

//! `atomos-operations`, the operations service of a person (decision
//! 0335): the long work of every app of theirs, and of their own
//! programs, run beyond the process that asked for it. The system's
//! service manager runs it as the person (`User=`), in the slice the
//! person's programs run in, and starts it by its name on the session bus
//! or at login where work waits. It keeps the work's journals in
//! `$XDG_STATE_HOME/atomos/operations` (`~/.local/state` where the
//! variable is not set), the folders each work was handed in the service
//! manager's store of descriptors (`NOTIFY_SOCKET`), which hands them back
//! after its own crash (`LISTEN_FDS`, `LISTEN_FDNAMES`), and runs each job
//! in a helper of its own. It says its lines in its journal, each with
//! its priority (`atomos_journal::Process`), and ends with success on `SIGTERM` --
//! systemd's stop, at the end of the session -- once every run has
//! stopped in order. `--version` says its version.
//!
//! `atomos-operations copy <count> <service> <proven>` is a copy's helper,
//! and `atomos-operations clean <count> <service> <proven>` the helper
//! that removes what an ended work staged and nothing else, which the
//! service starts of its own program for each run (`running::Helpers`),
//! `<service>` its own process's ID: handed the service's standard error
//! as descriptor 2, the copy's journal as 3, its channel to the service as
//! 4 and `<count>` folders from 5 on -- the destination, then each folder
//! the sources are in --, it asks the kernel to kill it when the service
//! ends, and ends at once where the service has ended already; it takes
//! its descriptors and confines itself before it reads a byte of them,
//! Landlock granting it what its operation does beneath those folders of
//! what the app proved there (`<proven>`, `proof`) and nothing else
//! (`running::Operation`); then it reads the request -- one of that
//! operation, or it ends --, runs it, tells how far it is and how it
//! ended, and waits on its channel until the service ends it -- or the
//! channel closes, which ends it at once, whatever it was doing.

#![forbid(unsafe_code)]

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use atomos_dbus::connection::{self, Connection};
use atomos_journal::Priority;
use atomos_operations::copying::BARRIER;
use atomos_operations::journal::{Boot, Unnamed};
use atomos_operations::running::{self, Helpers, Operation};
use atomos_operations::service::{Places, Service, Setting, Store};
use atomos_operations::serving::{self, CALL};
use atomos_syscall::landlock::AccessFs;
use atomos_syscall::process::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_syscall::signal::{Masking, SignalSet, pthread_sigmask};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Signal, set_parent_process_death_signal};

/// Why the service could not serve.
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("it takes no argument but --version")]
    Arguments,
    #[error("the folders the service manager kept could not be taken: {0}")]
    Kept(Errno),
    #[error("where the program itself is could not be read")]
    Program(#[source] std::io::Error),
    #[error("DBUS_SESSION_BUS_ADDRESS names no session bus")]
    NoBus,
    #[error("neither XDG_STATE_HOME nor HOME is set: there is no place to keep the work")]
    NoState,
    #[error(transparent)]
    Boot(#[from] Unnamed),
    #[error(transparent)]
    Loop(#[from] atomos_event_loop::Error),
    #[error(transparent)]
    Bus(#[from] connection::Error),
    #[error(transparent)]
    Serving(#[from] serving::Error),
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if let [mode, count, service, proven] = arguments.as_slice()
        && let Some(operation) = Operation::of(mode)
    {
        helper(operation, count, service, proven);
    }
    let out = &mut atomos_journal::Process;
    match run(&arguments, out) {
        Ok(signal) => {
            serving::say(
                out,
                Priority::Info,
                &format!("stopped in order, as {signal} asked"),
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            serving::say(out, Priority::Error, &atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// A helper of `operation`, handed `count` folders by the service of
/// process ID `service`, the app having `proven` what it may beneath the
/// destination: confined first thing, granted what the operation does
/// there of that and no more, and then its work. It never returns: the
/// service ends it, or its end; where it was handed nothing it can take,
/// or the service has ended, it ends at once.
fn helper(operation: Operation, count: &str, service: &str, proven: &str) -> ! {
    // Killed by the kernel as the service ends, however it ends: a helper
    // that outlived it would write on beside the run that goes on with its
    // work. A service that ended before it was asked is no longer its
    // parent, and the helper ends.
    let killed = set_parent_process_death_signal(Some(Signal::KILL));
    if killed.is_err() || service.parse().ok() != Some(std::os::unix::process::parent_id()) {
        std::process::exit(0)
    }
    // The service manager ends a unit by `SIGTERM` to every process of it
    // at once: the helper's stop is the service's to hand on, in order,
    // through the channel, and only `SIGKILL` ends it otherwise.
    // Neither fails for these two signals and the way asked.
    let _ = SignalSet::empty()
        .with(Signal::TERM)
        .and_then(|set| set.with(Signal::INT))
        .and_then(|set| pthread_sigmask(Masking::Block, set));
    let given = count
        .parse()
        .ok()
        .and_then(|count| running::given(count).ok());
    // Rights the kernel does not name are none the service grants.
    let proven = proven.parse().ok().and_then(AccessFs::from_bits);
    let (Some(mut given), Some(proven)) = (given, proven) else {
        // Handed nothing it can take: nothing is left to do.
        std::process::exit(0)
    };
    running::confine(&given, operation, proven);
    running::serve(&mut given, operation, proven)
}

/// The service run, until it is stopped: which signal stopped it.
fn run(arguments: &[String], out: &mut dyn atomos_journal::Journal) -> Result<Signal, Error> {
    // The service manager's descriptors first, before the program opens
    // any of its own (`take_inherited`); then the stop signals, blocked
    // and read from a descriptor before any thread is made: from here the
    // two are the loop's, and every run stops in order.
    let kept = kept(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::env::var("LISTEN_FDNAMES").ok().as_deref(),
    )?;
    let signals = atomos_event_loop::Signals::new(&[Signal::TERM, Signal::INT])?;
    // Each piece of work holds a descriptor of each of its folders: the
    // soft limit of descriptors -- 1024, for `select(2)`'s sake, which the
    // service does not use -- raised to the hard one the service manager
    // gives it. Neither call fails for the process's own limit so raised.
    let _ = getrlimit(Resource::Nofile).and_then(|limit| {
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: limit.maximum,
                ..limit
            },
        )
    });
    if !arguments.is_empty() {
        return Err(Error::Arguments);
    }
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").map_err(|_| Error::NoBus)?;
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .ok_or(Error::NoState)?;
    let boot = Boot::of(Path::new(Boot::KERNEL))?;
    let program = std::env::current_exe().map_err(Error::Program)?;
    let uid = atomos_syscall::process::getuid().as_raw();
    let mut bus = Connection::open(&address, CALL)?;
    let (ping, ended) = atomos_event_loop::make_ping()?;
    let mut service = Service::new(Setting {
        runner: Arc::new(Helpers { program }),
        places: Places {
            journals: state.join("atomos").join("operations"),
            processes: PathBuf::from("/proc"),
        },
        store: Store::at(std::env::var("NOTIFY_SOCKET").ok()),
        boot,
        uid,
        barrier: Some(BARRIER),
        ping,
    });
    Ok(serving::serve(
        &mut service,
        &mut bus,
        (signals, ended),
        kept,
        out,
    )?)
}

/// The descriptors the service manager handed the process, each with its
/// name, as `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` say them: none
/// where they are not this process's.
fn kept(
    pid: Option<&str>,
    count: Option<&str>,
    names: Option<&str>,
) -> Result<Vec<(String, OwnedFd)>, Error> {
    let ours = pid.and_then(|pid| pid.parse::<u32>().ok()) == Some(std::process::id());
    let Some(count) = count
        .and_then(|count| count.parse::<usize>().ok())
        .filter(|_| ours)
    else {
        return Ok(Vec::new());
    };
    let descriptors = atomos_syscall::io::take_inherited(count).map_err(Error::Kept)?;
    let names = names.unwrap_or_default().split(':').map(str::to_owned);
    Ok(names.zip(descriptors).collect())
}
