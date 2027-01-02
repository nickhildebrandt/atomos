// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-notifications`, the atomos Desktop's notification daemon.
//!
//! It serves `org.freedesktop.Notifications`, `org.gtk.Notifications` and
//! the shell's `de.ts13.atomos.Notifications1` on the session bus that
//! `DBUS_SESSION_BUS_ADDRESS` names, or else at `bus` in the person's
//! runtime directory (`atomos_dbus::address::of`), and keeps what it holds in
//! `atomos/notifications` in the person's state directory, as
//! `atomos-directories` finds it (`$XDG_STATE_HOME`, else
//! `~/.local/state`). Do Not Disturb is the person's setting of the
//! desktop's, which it reads, watches and writes through
//! atomos-preferences ([`atomos_notifications::desktop`]): a change the
//! Settings make is heard by the watch and told to the shell; one the
//! shell asks is written there, and where another writer holds the file's
//! lock, the lock is waited for on a thread whose end the loop hears; the
//! directory the preferences are kept in, removed or moved away, is made
//! and watched again, and the file read as it is then. Preferences that
//! cannot be opened -- the image's settings file refused, say -- never
//! silence it: it serves on with Do Not Disturb off, its initial value,
//! says so once, and opens them again on the watch's next word. The shell's
//! interface answers the connection that owns
//! `de.ts13.atomos.DesktopShell` alone: the daemon asks the bus who
//! does at its start and follows the bus's word of each change after. Who
//! sent a notification it asks the bus and reads from `/proc`
//! (`atomos_notifications::caller`).
//!
//! A change is written within a second of it and at most once a second
//! (`pacing`), not before its caller is answered: one peer's loop of
//! notifications cannot make the disk's work endless, and its messages are
//! handled a bounded number at a time, so that it holds back neither a
//! write nor a stop. A write that fails is said once, tried again each
//! second -- said again when it succeeds -- and tried once more before the
//! daemon ends. What waits to be written is written before the daemon
//! ends, however it ends in order: `SIGTERM` -- systemd's stop, at the end
//! of the session -- and `SIGINT`, which it reads from a descriptor in its
//! loop and ends on with success, and its bus going away, which it ends on
//! with the bus's error. So nothing a caller was told is lost but by a
//! crash or `SIGKILL`, which lose a second at the most, or by a disk that
//! refuses the record to the end, which is said. Another owner of one of
//! its names ends it: two daemons would split the list. Its entries go to
//! the journal through atomos-journal (decision 0256). It takes no word of
//! its own ([`atomos_notifications::command_line`]) and answers `--help`
//! and `--version`.

#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::io;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_dbus::address::{self, Bus};
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::owner::{Followed, Heard};
use atomos_directories::{Base, Directories};
use atomos_event_loop::{
    EventLoop, FileChange, Generic, LoopHandle, PostAction, Received, Signals,
};
use atomos_journal::Priority;
use atomos_journal::message::notifications::{
    NOTIFICATIONS_NOT_SERVED, NOTIFICATIONS_RECORD_NOT_READ, NOTIFICATIONS_RECORD_NOT_WRITTEN,
    NOTIFICATIONS_RECORD_WRITTEN_AGAIN, NOTIFICATIONS_SERVING, NOTIFICATIONS_STOPPING,
};
use atomos_notifications::caller;
use atomos_notifications::command_line::COMMAND_LINE;
use atomos_notifications::desktop::{Desktop, Waited};
use atomos_notifications::pacing::{self, Pacer};
use atomos_notifications::record;
use atomos_notifications::service::{self, NAMES, SHELL};
use atomos_notifications::store::Store;
use atomos_preferences::Places;
use atomos_syscall_process::process::Signal;

/// How long a call to the bus may take.
const CALL: Duration = Duration::from_secs(5);

/// How long the daemon waits for a message at once where no write waits;
/// it waits again after.
const IDLE: Duration = Duration::from_secs(3600);

/// `RequestName`'s `DO_NOT_QUEUE`, and its answer for the primary owner.
const DO_NOT_QUEUE: u32 = 4;
const PRIMARY: u32 = 1;

atomos_error::error! {
    /// Why the daemon ended.
    #[derive(Debug)]
    enum Error {
        /// No session bus is named, or its variable holds what is no text.
        #[error(transparent)]
        Unnamed(#[from] address::Unnamed),
        /// The person's state directory is not known.
        #[error("there is no place to keep the notifications")]
        NoState(#[source] atomos_directories::Error),
        /// The person's configuration directory is not known.
        #[error("there is no place of the person's settings")]
        NoConfiguration(#[source] atomos_directories::Error),
        /// The bus failed.
        #[error(transparent)]
        Bus(#[from] connection::Error),
        /// One of its names has another owner.
        #[error("{0} has another owner on the session bus")]
        Taken(&'static str),
        /// The stop signals could not be read from a descriptor, or the loop
        /// that waits on them and on the bus could not be made or turned.
        #[error("the loop that waits on the bus and the stop signals failed")]
        Loop(#[from] atomos_event_loop::Error),
        /// The bus's descriptor could not be duplicated for the loop.
        #[error("the session bus's descriptor could not be handed to the loop")]
        Descriptor(#[from] io::Error),
    }
}

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return ExitCode::from(status);
    }
    let Err(error) = run();
    atomos_journal::say(
        Priority::Error,
        &NOTIFICATIONS_NOT_SERVED,
        atomos_error::said(&error),
    );
    ExitCode::FAILURE
}

/// Where the processes' files are read, a notification's sender's among
/// them.
const PROCESSES: &str = "/proc";

/// What arrived in the loop: a stop signal, the watch's word of the
/// desktop's preferences, and the file's lock a change waited for.
#[derive(Default)]
struct Arrived {
    /// The stop signal, where one came.
    signal: Option<Signal>,
    /// What the watch told, not yet read.
    files: Vec<FileChange>,
    /// What a thread that waited for their lock handed over.
    taken: Vec<Received<Waited>>,
}

/// What the daemon holds while it serves.
struct Daemon {
    store: Store,
    /// The desktop's preferences: Do Not Disturb.
    desktop: Desktop,
    /// The loop's handle, which their watch is inserted with again where
    /// it ended.
    handle: LoopHandle<Arrived>,
    /// The person's user, whose processes alone may notify.
    uid: u32,
    /// Where the record is kept.
    path: PathBuf,
    /// Who owns the shell's name, followed.
    shell: Followed,
    pacer: Pacer,
    /// Whether the last write failed, and was said.
    failing: bool,
}

impl Daemon {
    /// `message` taken in: the messages that answer it. The bus's word of
    /// the shell's name changes who the shell is -- its one reaction: the
    /// shell's interface answers and signals the new owner alone, and
    /// nobody while nobody owns it --; a call is answered, and a change it
    /// makes waits for its write -- a notification's sender asked of `bus`
    /// first --; anything else is nothing to answer.
    fn answered(&mut self, message: &Message, bus: &mut Connection) -> Vec<Message> {
        if matches!(self.shell.heard(message), Heard::Owner(_))
            || message.kind() != Kind::MethodCall
        {
            return Vec::new();
        }
        let uid = self.uid;
        let told = || {
            let sender = message.sender().map_or_default(ToString::to_string);
            caller::told(bus, &sender, uid, Path::new(PROCESSES), CALL)
        };
        let desktop = &mut self.desktop;
        let answer = service::answer(
            &mut self.store,
            message,
            self.shell.owner().map(AsRef::as_ref),
            told,
            |on| desktop.choose(on),
            now_us(),
            atomos_version::STATED,
        );
        if answer.changed {
            self.pacer.changed(Instant::now());
        }
        answer.messages
    }

    /// What the loop heard of the desktop's preferences taken in: the
    /// watch's word read, Do Not Disturb followed where another writer
    /// changed it and the shell told; the lock a change waited for used
    /// to write it. The messages to send.
    fn heard(&mut self, arrived: &mut Arrived) -> Vec<Message> {
        let mut another_wrote = false;
        for change in std::mem::take(&mut arrived.files) {
            let handle = &self.handle;
            another_wrote |= self
                .desktop
                .heard(change, |watch| handle.insert_source(watch, noted).map(drop));
        }
        for received in std::mem::take(&mut arrived.taken) {
            self.desktop.taken(received);
        }
        if !another_wrote {
            return Vec::new();
        }
        let changes = self.store.set_do_not_disturb(self.desktop.do_not_disturb());
        service::told(&self.store, changes, self.shell.owner().map(AsRef::as_ref))
    }

    /// The record written at `now`. One that cannot be written is said --
    /// once, not at each try -- tried again an interval later, and the
    /// store still served: a full disk takes the notifications' memory
    /// across a restart, not the notifications. Written again after it
    /// failed, that is said too.
    fn write(&mut self, now: Instant) {
        match record::save(&self.store, &self.path) {
            Ok(()) => {
                if self.failing {
                    atomos_journal::say(
                        Priority::Info,
                        &NOTIFICATIONS_RECORD_WRITTEN_AGAIN,
                        "the notifications' record is written again",
                    );
                }
                self.failing = false;
                self.pacer.written(now);
            }
            Err(error) => {
                if !self.failing {
                    atomos_journal::say(
                        Priority::Error,
                        &NOTIFICATIONS_RECORD_NOT_WRITTEN,
                        format_args!("{}; tried again each second", atomos_error::said(&error)),
                    );
                }
                self.failing = true;
                self.pacer.failed(now);
            }
        }
    }
}

/// The watch's word of the desktop's preferences, taken in after the
/// turn.
fn noted(change: FileChange, arrived: &mut Arrived) {
    arrived.files.push(change);
}

/// Serves until `SIGTERM` or `SIGINT`, which end the process with success,
/// or why it cannot -- its bus gone among them; what waits to be written is
/// written first.
fn run() -> Result<Infallible, Error> {
    // Blocked and read from a descriptor before anything else: from here
    // the two are the loop's, however soon they come, and end it with
    // what waits written.
    let signals = Signals::new(&[Signal::TERM, Signal::INT])?;
    let address = address::of_the_process(Bus::Session)?;
    let directories = Directories::of_this_process();
    let state = directories.base(Base::State).map_err(Error::NoState)?;
    let path = record::path(state);
    let mut store = record::load(&path).unwrap_or_else(|error| {
        atomos_journal::say(
            Priority::Warning,
            &NOTIFICATIONS_RECORD_NOT_READ,
            format_args!(
                "{}; starting with no notifications",
                atomos_error::said(&error)
            ),
        );
        Store::default()
    });
    let mut bus = Connection::open(&address, CALL)?;
    for name in NAMES {
        if bus.request_name(name, DO_NOT_QUEUE, CALL)? != PRIMARY {
            return Err(Error::Taken(name.word()));
        }
    }
    let shell = Followed::follow(&mut bus, SHELL.word(), CALL)?;
    // The desktop's preferences, opened once the daemon is the one that
    // serves: Do Not Disturb, the person's setting. Where they cannot be,
    // that is said, and it serves on with the initial value.
    let places = Places::of(&directories).map_err(Error::NoConfiguration)?;
    let (lock, locks) = atomos_event_loop::channel(NonZeroUsize::MIN)?;
    let mut desktop = Desktop::open(
        places,
        || -> Box<dyn atomos_journal::Journal + Send> { Box::new(atomos_journal::Process) },
        Box::new(atomos_journal::Process),
        lock,
    );
    let mut event_loop = EventLoop::new()?;
    let handle = event_loop.handle();
    // The bus's descriptor wakes the loop alone: the messages are read
    // after each turn, those read already with an answer among them.
    let readable = Generic::<_, Infallible>::new(bus.as_fd().try_clone_to_owned()?);
    handle.insert_source(readable, |_, _| Ok(PostAction::Continue))?;
    handle.insert_source(signals, |signal, arrived: &mut Arrived| {
        arrived.signal = Some(signal);
    })?;
    // The desktop's preferences: the watch's word and a lock waited for,
    // each taken in after the turn; a watch that fails is said, and the
    // daemon serves on.
    desktop.watch(|watch| handle.insert_source(watch, noted).map(drop));
    handle.insert_source(locks, |received, arrived: &mut Arrived| {
        arrived.taken.push(received);
    })?;
    // Do Not Disturb as the person's setting holds it at the start: the
    // shell asks the state when it comes, so nobody is told of it here.
    let _untold = store.set_do_not_disturb(desktop.do_not_disturb());
    atomos_journal::say(
        Priority::Info,
        &NOTIFICATIONS_SERVING,
        format_args!(
            "serving {} notification(s) from the notifications' record",
            store.notifications().len()
        ),
    );
    let mut daemon = Daemon {
        store,
        desktop,
        handle,
        uid: atomos_syscall::process::getuid().as_raw(),
        path,
        shell,
        pacer: Pacer::default(),
        failing: false,
    };
    let served = serve(&mut bus, &mut event_loop, &mut daemon);
    // However the loop ended, what a caller was told is kept: the last
    // try, said whatever was said before, as what it does not write is
    // lost.
    if daemon.pacer.pending() {
        daemon.failing = false;
        daemon.write(Instant::now());
    }
    // The run ends by a stop signal or a failure: the signal is named.
    let asked = served?.map_or_else(String::new, |signal| format!(", as {signal} asked"));
    atomos_journal::say(
        Priority::Notice,
        &NOTIFICATIONS_STOPPING,
        format_args!("stopping{asked}"),
    );
    // Ended here, the block of the stop signals still held -- the loop's
    // source of them never lifts it: one more that came while it stopped,
    // a second SIGTERM or Ctrl-C, is read by nobody, rather than ending it
    // by its default action, with another status.
    std::process::exit(0)
}

/// Answers what comes on `bus`, follows the desktop's preferences and
/// writes the record as its pacer asks, turning `event_loop`'s run between,
/// until a stop signal comes: which one.
fn serve(
    bus: &mut Connection,
    event_loop: &mut EventLoop<Arrived>,
    daemon: &mut Daemon,
) -> Result<Option<Signal>, Error> {
    let stop = event_loop.stop();
    let mut arrived = Arrived::default();
    let mut failed = Ok(());
    event_loop.run(&mut arrived, |arrived| {
        // Do Not Disturb as the Settings changed it, told to the shell
        // before what the bus brings; then what came, without waiting --
        // what an answer read with it as well as what the socket holds --
        // a turn's worth at the most.
        let told = daemon.heard(arrived);
        let more = told
            .iter()
            .try_for_each(|message| bus.send(message, CALL).map(drop))
            .and_then(|()| {
                pacing::turn(|| {
                    let Some(message) = bus.receive(Duration::ZERO)? else {
                        return Ok(false);
                    };
                    for reply in daemon.answered(&message, bus) {
                        bus.send(&reply, CALL)?;
                    }
                    Ok::<_, connection::Error>(true)
                })
            });
        // A signal ends the run after the turn that follows it, what came
        // before it answered; a bus that fails ends it at once.
        let more = match more {
            Ok(more) if arrived.signal.is_none() => more,
            Ok(_) => {
                stop.stop();
                return None;
            }
            Err(error) => {
                failed = Err(error.into());
                stop.stop();
                return None;
            }
        };
        let now = Instant::now();
        if daemon.pacer.due(now) {
            daemon.write(now);
        }
        // Where more may wait, the loop only looks at the signals before
        // the next turn.
        Some(if more {
            Duration::ZERO
        } else {
            daemon.pacer.wait(now).unwrap_or(IDLE)
        })
    })?;
    failed.map(|()| arrived.signal)
}

/// Microseconds since the epoch: a notification's time.
fn now_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_micros()).unwrap_or(i64::MAX)
        })
}
