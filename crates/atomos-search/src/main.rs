// SPDX-License-Identifier: Apache-2.0

//! `atomos-search serve`, the person's search service (decision 0205,
//! roadmap M22.48): a service of the person's session that holds every
//! name of their home in memory and answers the shell's search for file
//! names on the session bus (`org.gnome.Shell.SearchProvider2`, decision
//! 0262), as the one provider of them.
//!
//! At its start, while it has one thread, it opens the home, asks the
//! privileged service for the home's feed -- before anything is walked, so
//! that every change from then on waits in the kernel's queue -- and,
//! where the home is no home dataset and is granted none, follows it by a
//! group of its own ([`atomos_search::home`]); it reads the index kept at
//! the last session, so that a search is answered at once, takes its name
//! on the bus, and then walks and follows the home on a thread of its own
//! ([`atomos_search::follower`]) while it answers
//! ([`atomos_search::serving`]), the follower asked by the serving thread to
//! catch up where a caller waits for that. `SIGTERM`, the session's end, writes the
//! index once more and ends it; a failure ends it with its reason in the
//! journal, and the person's service manager starts it again.

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_directories::Directories;
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Personal};
use atomos_journal::message::Message;
use atomos_journal::message::search::{
    SEARCH_KEPT_INDEX_UNREAD, SEARCH_NOT_SERVING, SEARCH_SERVING, SEARCH_STARTED_WRONGLY,
};
use atomos_journal::{Journal, Priority, Stream};
use atomos_search::follower;
use atomos_search::index::{Index, OwnGroup};
use atomos_search::names::Names;
use atomos_search::{serving, store};
use atomos_search_feed_interface::client;
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall::signal::{Masking, SignalSet, SignalfdFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

/// What the program is asked, where it is asked anything else.
const USAGE: &str = "usage: atomos-search serve (the person's service manager runs it)";

/// The variable the session's bus is found by.
const SESSION_BUS: &str = "DBUS_SESSION_BUS_ADDRESS";

/// Where the index is kept, beneath the home (decision 0205, point 7).
const KEPT: &str = ".cache/atomos/search/names";

/// The longest opening the bus's connection waits.
const OPENING: Duration = Duration::from_secs(5);

/// The most threads a walk lists with: four, beyond which a walk of a
/// home is no faster (measurement 0151); fewer where the machine has fewer.
const WALKERS: usize = 4;

/// Says `text`, an instance of the catalogue's `message`, with `fields` of
/// its own beside it, to the journal at `priority`, on standard error as
/// text, which journald reads: the one place the program writes a line
/// (§5d rule 27). A person's path is a field ([`follower::PATH`]), never
/// part of `text`.
#[track_caller]
fn say(priority: Priority, message: &'static Message, text: &str, fields: &[Field]) {
    let journal: &mut dyn Journal = &mut Stream;
    journal.record(&Entry::new(priority, message, text).with(fields));
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if arguments != ["serve"] {
        say(Priority::Error, &SEARCH_STARTED_WRONGLY, USAGE, &[]);
        return ExitCode::from(2);
    }
    match served() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The home that could not be opened, a field of its own.
            let home: Vec<Field> = match &error {
                Error::Home { path, .. } => vec![Field::new(follower::PATH, &Personal(path))],
                _ => Vec::new(),
            };
            say(
                Priority::Error,
                &SEARCH_NOT_SERVING,
                &atomos_error::said(&error),
                &home,
            );
            ExitCode::FAILURE
        }
    }
}

/// Why the service could not serve, or ended.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// The environment names no home.
    #[error("the service knows no home")]
    NoHome(#[source] atomos_directories::Error),
    /// The environment names no session bus.
    #[error(
        "neither {SESSION_BUS} nor XDG_RUNTIME_DIR is set, and the service knows no session bus \
         without them"
    )]
    NoBus,
    /// The home could not be opened.
    #[error("the home could not be opened")]
    Home {
        /// The home.
        path: PathBuf,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
    /// The signals of the session's end could not be taken.
    #[error("the signals of the session's end could not be taken")]
    Signals(#[source] Errno),
    /// The descriptors the threads are woken by could not be made.
    #[error("the descriptors the service's threads are woken by could not be made")]
    Descriptors(#[source] Errno),
    /// The session bus could not be reached.
    #[error("the session bus could not be reached")]
    Bus(#[from] connection::Error),
    /// The provider was not served.
    #[error(transparent)]
    Served(#[from] serving::Error),
    /// The home's changes could not be followed.
    #[error(transparent)]
    Followed(#[from] follower::Error),
    /// The follower's end could not be told.
    #[error("the follower's end could not be told")]
    Told(#[source] std::io::Error),
}

/// The service served until the session's end.
fn served() -> Result<(), Error> {
    let directories = Directories::of_this_process();
    let home_path = directories.home().map_err(Error::NoHome)?.to_path_buf();
    // The person's bus at its place in their runtime directory where the
    // environment names none, as a client of the session's finds it.
    let address = std::env::var(SESSION_BUS)
        .ok()
        .or_else(|| {
            directories
                .runtime()
                .ok()
                .map(|runtime| format!("unix:path={}", runtime.join("bus").display()))
        })
        .ok_or(Error::NoBus)?;
    // Taken before any thread is made, so that every thread has them
    // blocked and the signal descriptor alone hears them.
    let ending = SignalSet::empty()
        .with(Signal::TERM)
        .and_then(|set| set.with(Signal::INT))
        .map_err(Error::Signals)?;
    atomos_syscall::signal::pthread_sigmask(Masking::Block, ending).map_err(Error::Signals)?;
    let signals =
        atomos_syscall::signal::signalfd(ending, SignalfdFlags::CLOEXEC).map_err(Error::Signals)?;
    let opened = atomos_syscall::fs::open(
        home_path.as_os_str().as_bytes(),
        OFlags::RDONLY | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .map_err(|source| Error::Home {
        path: home_path.clone(),
        source,
    })?;
    let asked = client::requested(Path::new(atomos_search_feed_interface::SOCKET), &opened);
    let (home, source) = follower::followed(opened, asked, OwnGroup::new, &say);
    let kept = home_path.join(KEPT);
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(WALKERS);
    let index = Arc::new(RwLock::new(Index::new(home, kept_names(&kept), threads)));
    let mut connection = Connection::open(&address, OPENING)?;
    serving::named(&mut connection)?;
    say(
        Priority::Info,
        &SEARCH_SERVING,
        &format!("serving {}", atomos_search::interface::NAME),
        &[Field::new(follower::PATH, &Personal(&home_path))],
    );
    let stop = serving::stop().map_err(Error::Descriptors)?;
    let ended = serving::stop().map_err(Error::Descriptors)?;
    let catching_up = follower::CatchingUp::new().map_err(Error::Descriptors)?;
    // The follower's end, read once the scope has joined it -- a panic of
    // it the scope's own.
    let mut followed = Ok(());
    let served = std::thread::scope(|scope| {
        let following = &mut followed;
        scope.spawn(|| {
            *following = follower::follow(
                &index,
                source,
                stop.as_fd(),
                &catching_up,
                &kept,
                follower::KEPT_AFTER,
                &say,
            );
            // Where it cannot be told, the bus's end ends the service.
            let _ = serving::stopped(&ended);
        });
        let served = serving::serve(
            &mut connection,
            &index,
            &home_path,
            &catching_up,
            &[signals.as_fd(), ended.as_fd()],
        );
        let told = serving::stopped(&stop).map_err(Error::Told);
        served.map_err(Error::from).and(told)
    });
    served?;
    Ok(followed?)
}

/// The names kept at `kept` by the last session; none where there are none
/// or they are refused, which is said.
fn kept_names(kept: &Path) -> Names {
    let refused = match std::fs::read(kept) {
        Ok(bytes) => match store::read(&bytes) {
            Ok(names) => return names,
            Err(error) => atomos_error::said(&error),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Names::new(),
        Err(error) => atomos_error::said(&error),
    };
    say(
        Priority::Notice,
        &SEARCH_KEPT_INDEX_UNREAD,
        &format!(
            "the index kept at the last session is not read, and the home is walked before it \
             answers: {refused}"
        ),
        &[Field::new(follower::PATH, &Personal(kept))],
    );
    Names::new()
}
