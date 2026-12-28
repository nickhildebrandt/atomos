// SPDX-License-Identifier: Apache-2.0

//! The watchdog of an app's main loop (roadmap M7.81; the desktop's
//! rulebook, R16.5): one for every app of atomos's, started with its
//! application, which says why the app did not answer -- the work its main
//! loop was doing and what its main thread waited for in the kernel --
//! where the loop has not returned for [`UNANSWERED`].
//!
//! The app's start is no hang: until a window of it has drawn its first
//! frame -- what the compositor, too, measures as the start and not as an
//! answer -- no mark opens a wait.
//!
//! The main thread marks each dispatch the kit can see begin with the name
//! of its [`Handler`], an entry of a table written in the source: input
//! reaching a window (its capture phase, before any widget of the app's
//! hears it), a frame's drawing (the frame clock's `before-paint`, before
//! its update, layout and paint), and a worker's report (`worker`), which
//! goes to the watchdog of the main loop its thread runs
//! ([`watch_main_loop`]). The
//! first mark after the loop returned opens a wait and asks the loop to
//! answer as it next returns -- an idle at `G_PRIORITY_HIGH`, dispatched
//! before any other source -- which ends it; marks within it name the work
//! as it goes on. A mark is a lock taken and a field written; nothing runs
//! while the app is idle.
//!
//! The watchdog's own thread is woken from idle by the first wait that
//! opens, and then sleeps until that wait is [`UNANSWERED`] old: a deadline
//! of the wait, never a timer that wakes by itself. Waits that open and end
//! meanwhile -- a frame's, sixty a second while a window animates -- do not
//! wake it: as it wakes, it reads the wait open, sleeps until that one is
//! as old, or goes idle where none is. So a hang is said as its wait
//! reaches [`UNANSWERED`], whichever wait it is, while the thread wakes a
//! few times a second at the most as the app works, not twice a frame
//! (measured: roadmap M7.81). Past it, the thread reads from the kernel what
//! the main thread is doing -- `proc(5)`'s `/proc/self/task/<tid>/syscall`,
//! the system call it waits in and its arguments, and `wchan`, the kernel's
//! function it sleeps in -- and, where the call's first argument is a
//! descriptor, the kind of the file it was made on and its file system,
//! never its path or name ([`OpenFile`]); and says [`MAIN_LOOP_DID_NOT_ANSWER`]
//! at once: a notice, said while the app still hangs, so that it is there
//! however the hang ends. As the loop answers, it says how long the wait
//! was, a warning from [`UNANSWERED_LONG`]. No stack is walked: that would
//! need `unsafe`, which the kit forbids (CONTRIBUTING §3).
//!
//! What GLib dispatches without the kit -- an app's own timer, a reply of
//! D-Bus, a file's callback -- is marked by no handler of the kit's: GLib
//! gives no safe hook into every dispatch. A hang there opens no wait --
//! the main thread, caught in it, marks nothing, and input given to the
//! app meanwhile waits unread -- and only the compositor can see it: its
//! liveness pings the app as it sends it a press of a key or a button or a
//! frame of scrolling, configures a window of it the person laid out anew,
//! or asks it to close a window (`atomos-compositor`'s `liveness` and
//! `responsiveness`), so such a hang is recorded once one of those comes,
//! and not before.

use std::cell::RefCell;
use std::os::unix::fs::MetadataExt as _;
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use std::{fs, io};

use atomos_journal::Journal;
use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::desktop::{
    ANSWERED, APP_ID, FILE_KIND, FILE_SYSTEM, HANDLER, MAIN_LOOP_DID_NOT_ANSWER, SYSTEM_CALL,
    UNANSWERED, UNANSWERED_LONG, UNANSWERED_MS, WAIT_CHANNEL,
};
use atomos_syscall::fs::FileType;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall_process::process::Pid;
use gtk::prelude::*;

/// The work an app's main loop does, as the kit marks it: the table a
/// mark names its work by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handler {
    /// A key, pressed or released, reaching a window.
    Key,
    /// A pointer's button, pressed or released, reaching a window.
    Button,
    /// A scroll reaching a window.
    Scroll,
    /// A touch reaching a window.
    Touch,
    /// A frame of a window drawn: its update, layout and paint.
    Frame,
    /// A worker's report handled on the main thread (`worker`).
    WorkerReport,
}

impl Handler {
    /// Its word, as an entry's [`HANDLER`] says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Button => "button",
            Self::Scroll => "scroll",
            Self::Touch => "touch",
            Self::Frame => "frame",
            Self::WorkerReport => "worker-report",
        }
    }

    /// What it is, for a person reading an entry.
    const fn doing(self) -> &'static str {
        match self {
            Self::Key => "handling a key",
            Self::Button => "handling a button",
            Self::Scroll => "handling a scroll",
            Self::Touch => "handling a touch",
            Self::Frame => "drawing a frame",
            Self::WorkerReport => "handling a worker's report",
        }
    }
}

/// The system calls whose first argument is the descriptor they are made
/// on: the file an entry names.
const ON_A_DESCRIPTOR: &[&str] = &[
    "read",
    "write",
    "pread64",
    "pwrite64",
    "readv",
    "writev",
    "preadv",
    "pwritev",
    "preadv2",
    "pwritev2",
    "fsync",
    "fdatasync",
    "syncfs",
    "sync_file_range",
    "fallocate",
    "ftruncate",
    "flock",
    "fcntl",
    "ioctl",
    "getdents64",
    "fstat",
    "lseek",
    "sendfile",
    "copy_file_range",
    "splice",
    "connect",
    "accept",
    "accept4",
    "recvfrom",
    "recvmsg",
    "recvmmsg",
    "sendto",
    "sendmsg",
    "sendmmsg",
    "epoll_wait",
    "epoll_pwait",
    "epoll_pwait2",
];

/// What a thread was doing in the kernel, as `proc(5)` said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// The system call it waited in, by its name; `none` where it was in
    /// none -- computing, or stopped outside a call -- and its number where
    /// the kernel's table this build knows has no name for it.
    pub system_call: String,
    /// The kernel's function it slept in; `none` where it slept in none.
    pub wait_channel: String,
    /// What the call was made on, where its first argument is a descriptor
    /// still open: the kind of its file and its file system, never a path
    /// or a name ([`OpenFile`]).
    pub file: Option<OpenFile>,
}

/// What a descriptor is open on, as an entry says it: the kind of its file
/// and the file system that holds it -- never its path or its name, which
/// are a person's (a document's name says what it is about; decision 0160
/// counts an application's logs as personal detail).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFile {
    /// `regular file`, `directory`, `pipe`, `socket`, `character device`,
    /// `block device`, or the kernel's name of an anonymous inode --
    /// `anon_inode:[eventfd]` --; `unknown` where the kernel said none.
    pub kind: String,
    /// The type of the file system its mount is, as `proc(5)`'s
    /// `mountinfo` names it -- `ext4`, `zfs`, `tmpfs` --; none where the
    /// file is on no mount of the process's: a pipe's, a socket's.
    pub file_system: Option<String>,
}

impl OpenFile {
    /// What this process's descriptor `descriptor` is open on, where it is
    /// open: read from `/proc/self/fd` and `fdinfo`, and the mount table
    /// by its one reader.
    fn of(descriptor: u64) -> Option<Self> {
        let link = format!("/proc/self/fd/{descriptor}");
        let target = fs::read_link(&link).ok()?;
        let file_type = fs::metadata(&link)
            .ok()
            .map(|metadata| FileType::from_raw_mode(metadata.mode()));
        let information = fs::read_to_string(format!("/proc/self/fdinfo/{descriptor}"));
        let mounts = atomos_mounts::table();
        Some(Self::read(
            &target.to_string_lossy(),
            file_type,
            information.as_deref().unwrap_or_default(),
            mounts.as_deref().unwrap_or_default(),
        ))
    }

    /// What `target` -- the descriptor's link in `/proc/self/fd` --, its
    /// `file_type`, where it could be read, `information` -- its `fdinfo`,
    /// whose `mnt_id` names its mount -- and `mounts` -- the process's
    /// mount table -- say of it. Of the link, only an anonymous inode's
    /// name is kept, the kernel's own word.
    fn read(
        target: &str,
        file_type: Option<FileType>,
        information: &str,
        mounts: &[atomos_mounts::Mount],
    ) -> Self {
        let kind = if target.starts_with("anon_inode:") {
            target.to_owned()
        } else {
            file_type.map_or(UNKNOWN, kind_of).to_owned()
        };
        let mount = information
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .and_then(|mount| mount.trim().parse::<u64>().ok());
        let file_system = mount.and_then(|mount| {
            mounts
                .iter()
                .find(|listed| listed.id == mount)
                .map(|listed| listed.kind.clone())
        });
        Self { kind, file_system }
    }
}

/// The kind of a file the kernel said nothing of.
const UNKNOWN: &str = "unknown";

/// The words an entry says a file of `file_type` by.
const fn kind_of(file_type: FileType) -> &'static str {
    match file_type {
        FileType::RegularFile => "regular file",
        FileType::Directory => "directory",
        FileType::Fifo => "pipe",
        FileType::Socket => "socket",
        FileType::CharacterDevice => "character device",
        FileType::BlockDevice => "block device",
        // A descriptor's file is read through its link, so a symbolic link
        // is never its type.
        FileType::Symlink | FileType::Unknown => UNKNOWN,
    }
}

impl Waiting {
    /// What the thread `thread` of this process is doing in the kernel, or
    /// why it could not be read.
    ///
    /// # Errors
    ///
    /// Where its `syscall` or `wchan` cannot be read: the thread is gone.
    pub fn of(thread: Pid) -> Result<Self, io::Error> {
        let task = format!("/proc/self/task/{}", thread.as_raw_nonzero());
        let call = fs::read_to_string(format!("{task}/syscall"))?;
        let channel = fs::read_to_string(format!("{task}/wchan"))?;
        Ok(Self::read(&call, &channel, OpenFile::of))
    }

    /// What `call` -- `/proc/<pid>/task/<tid>/syscall`: the call's number
    /// and its six arguments, `-1` and the stack outside a call, or
    /// `running` -- and `channel` -- its `wchan`, `0` where it sleeps in
    /// no function -- say, the file a descriptor names read by `file`.
    fn read(call: &str, channel: &str, file: impl FnOnce(u64) -> Option<OpenFile>) -> Self {
        let mut words = call.split_whitespace();
        let number = words.next().and_then(|word| word.parse::<u32>().ok());
        let (system_call, file) = match number {
            None => (NONE.to_owned(), None),
            Some(number) => match SystemCall::from_number(number) {
                None => (number.to_string(), None),
                Some(known) => {
                    let descriptor = words
                        .next()
                        .and_then(|word| word.strip_prefix("0x"))
                        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
                        .filter(|_| ON_A_DESCRIPTOR.contains(&known.word()));
                    (known.word().to_owned(), descriptor.and_then(file))
                }
            },
        };
        let wait_channel = match channel.trim() {
            "" | "0" => NONE.to_owned(),
            function => function.to_owned(),
        };
        Self {
            system_call,
            wait_channel,
            file,
        }
    }
}

/// The word for no call and no function.
const NONE: &str = "none";

/// A wait of the main loop: its number, since when, and the work it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Wait {
    number: u64,
    since: Instant,
    handler: Handler,
}

/// What the main thread and the watchdog's thread share.
#[derive(Debug, Default)]
struct State {
    /// The wait open, where one is.
    wait: Option<Wait>,
    /// The wait the watchdog's thread said as hanging, by its number.
    watched: Option<u64>,
    /// When that wait ended: a later wait, ended while the thread was
    /// saying it, does not take its place.
    ended: Option<(u64, Instant)>,
    /// How many waits were opened.
    opened: u64,
    /// When the last wait opened, open or ended.
    last_opened: Option<Instant>,
    /// Whether the app started: a window of it drew its first frame.
    started: bool,
    /// Whether the watchdog's thread sleeps with no wait to watch: the
    /// one state a wait that opens wakes it from.
    idle: bool,
    /// How often the watchdog's thread was woken ([`Shared::tell`]): what a
    /// test counts.
    told: u64,
    /// Whether the watchdog is to stop.
    stopping: bool,
}

/// The shared state and the condition its changes are told by.
#[derive(Debug, Default)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

impl Shared {
    /// The state, locked: a thread that panicked holding it left nothing
    /// half-written that a mark or a wait could misread.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the watchdog's thread to read `state`, changed, once it is let
    /// go: the one way it is woken, counted.
    fn tell(&self, mut state: MutexGuard<'_, State>) {
        state.told += 1;
        drop(state);
        self.changed.notify_all();
    }
}

/// The watchdog of a main loop: marked by the main thread, watched by a
/// thread of its own, which it stops and waits for as it is dropped.
#[derive(Debug)]
pub struct Watchdog {
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Watchdog {
    /// The watchdog of the main loop of `main`, a thread of this process,
    /// the loop of the application `app_id`, saying its entries in
    /// `journal`.
    ///
    /// # Errors
    ///
    /// Where its thread cannot be started.
    pub fn start(
        app_id: &str,
        main: Pid,
        journal: impl Journal + Send + 'static,
    ) -> Result<Self, io::Error> {
        let shared = Arc::new(Shared::default());
        let watched = Arc::clone(&shared);
        let app_id = app_id.to_owned();
        let thread = thread::Builder::new()
            .name("watchdog".to_owned())
            .spawn(move || watch(&watched, &app_id, main, journal))?;
        Ok(Self {
            shared,
            thread: Mutex::new(Some(thread)),
        })
    }

    /// The main loop began `handler`'s work: a wait opens where none is,
    /// and whether one did -- the loop is then to answer as it returns
    /// ([`Self::returned`]); within one, the wait does `handler`'s work
    /// from here on, until the next mark.
    ///
    /// Before the app started ([`Self::drawn`]) and once the watchdog
    /// stopped ([`Self::stop`]), no wait opens.
    pub fn dispatching(&self, handler: Handler) -> bool {
        let mut state = self.shared.lock();
        if !state.started || state.stopping {
            return false;
        }
        if let Some(wait) = &mut state.wait {
            wait.handler = handler;
            return false;
        }
        state.opened += 1;
        let since = Instant::now();
        state.wait = Some(Wait {
            number: state.opened,
            since,
            handler,
        });
        state.last_opened = Some(since);
        // Its thread is woken from idle alone: asleep until a wait it
        // watches reaches its age, it reads the wait open as it wakes.
        if state.idle {
            self.shared.tell(state);
        }
        true
    }

    /// A window of the app drew a frame: the app started, and its marks
    /// open waits from here on.
    pub fn drawn(&self) {
        self.shared.lock().started = true;
    }

    /// The main loop returned: the wait open ends -- its thread woken only
    /// where it said that wait as hanging, to say its end.
    pub fn returned(&self) {
        let mut state = self.shared.lock();
        if let Some(wait) = state.wait.take()
            && state.watched == Some(wait.number)
        {
            state.ended = Some((wait.number, Instant::now()));
            self.shared.tell(state);
        }
    }

    /// Stops the watchdog and waits for its thread: what the application
    /// does as it shuts down, its loop no longer answering, and what a
    /// drop does.
    pub fn stop(&self) {
        let mut state = self.shared.lock();
        state.stopping = true;
        self.shared.tell(state);
        let thread = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(thread) = thread {
            // A thread that panicked has nothing more to say.
            let _ = thread.join();
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop();
    }
}

/// What the watchdog's thread does next, as it reads the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// Say the wait open as hanging: it is [`UNANSWERED`] old.
    Say(Wait),
    /// Sleep this long, until the wait open -- or, where none is, the last
    /// one opened -- is [`UNANSWERED`] old: never longer.
    Sleep(Duration),
    /// Sleep until a wait opens: none is open, and the last one opened is
    /// [`UNANSWERED`] old.
    Idle,
}

impl State {
    /// What the watchdog's thread does next at `now`: a wait open is said
    /// as it reaches [`UNANSWERED`], by a sleep that ends then, whichever
    /// waits opened and ended before it.
    fn next(&self, now: Instant) -> Next {
        let since = self.wait.map(|wait| wait.since).or(self.last_opened);
        let age = since.map(|since| now.saturating_duration_since(since));
        match (self.wait, age) {
            (Some(wait), Some(age)) if age >= UNANSWERED => Next::Say(wait),
            (_, Some(age)) if age < UNANSWERED => Next::Sleep(UNANSWERED.saturating_sub(age)),
            _ => Next::Idle,
        }
    }
}

/// The watchdog's thread, until the watchdog stops: idle while no wait
/// opened for [`UNANSWERED`]; else asleep until the wait open -- or, where
/// none is, the last one opened -- is [`UNANSWERED`] old, not woken as
/// waits open and end meanwhile, and reading the wait open again as it
/// wakes; a wait that reached it said as hanging, and again as it ends.
fn watch(shared: &Shared, app_id: &str, main: Pid, mut journal: impl Journal) {
    let mut state = shared.lock();
    loop {
        if state.stopping {
            return;
        }
        let wait = match state.next(Instant::now()) {
            Next::Say(wait) => wait,
            Next::Sleep(left) => {
                let (slept, _timed_out) = shared
                    .changed
                    .wait_timeout_while(state, left, |state| !state.stopping)
                    .unwrap_or_else(PoisonError::into_inner);
                state = slept;
                continue;
            }
            Next::Idle => {
                state.idle = true;
                state = shared
                    .changed
                    .wait_while(state, |state| !state.stopping && state.wait.is_none())
                    .unwrap_or_else(PoisonError::into_inner);
                state.idle = false;
                continue;
            }
        };
        state.watched = Some(wait.number);
        drop(state);
        // Read while the main thread still hangs, outside the lock, which
        // its next mark takes.
        let waiting = Waiting::of(main).unwrap_or_else(|_| Waiting {
            system_call: NONE.to_owned(),
            wait_channel: NONE.to_owned(),
            file: None,
        });
        let said = Hang {
            app_id,
            handler: wait.handler,
            waiting: &waiting,
        };
        said.say(&mut journal, wait.since.elapsed(), false);
        state = shared
            .changed
            .wait_while(shared.lock(), |state| {
                !state.stopping && state.wait.map(|open| open.number) == Some(wait.number)
            })
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((_, at)) = state.ended.filter(|&(number, _)| number == wait.number) {
            said.say(&mut journal, at.saturating_duration_since(wait.since), true);
        }
    }
}

/// A hang of the main loop, as it is said.
#[derive(Debug, Clone, Copy)]
struct Hang<'a> {
    app_id: &'a str,
    handler: Handler,
    waiting: &'a Waiting,
}

impl Hang<'_> {
    /// Says it in `journal` after `unanswered`, `answered` at last or not
    /// yet.
    fn say(&self, journal: &mut impl Journal, unanswered: Duration, answered: bool) {
        let (message, fields) = self.entry(unanswered, answered);
        // The class goes by the field, as the compositor's has it: the
        // application a person ran is personal detail, the rest technical
        // (decision 0352).
        let borrowed: Vec<Field> = fields
            .iter()
            .map(|(name, value)| {
                if *name == APP_ID {
                    Field::new(name.clone(), &Personal(value.as_str()))
                } else {
                    Field::new(name.clone(), &Technical(value))
                }
            })
            .collect();
        let priority = if unanswered >= UNANSWERED_LONG {
            Priority::Warning
        } else {
            Priority::Notice
        };
        journal.record(&Entry::new(priority, &MAIN_LOOP_DID_NOT_ANSWER, &message).with(&borrowed));
    }

    /// Its message and fields after `unanswered`, `answered` or not.
    fn entry(&self, unanswered: Duration, answered: bool) -> (String, Vec<(FieldName, String)>) {
        let milliseconds = unanswered.as_millis().to_string();
        let end = if answered {
            "then answered"
        } else {
            "and has not answered yet"
        };
        let on = self
            .waiting
            .file
            .as_ref()
            .map_or_default(|file| match &file.file_system {
                Some(file_system) => format!(" on a {} of {file_system}", file.kind),
                None => format!(" on a {}", file.kind),
            });
        let message = format!(
            "{} did not answer for {milliseconds} ms, {end}: {}, waiting in {} ({}){on}",
            self.app_id,
            self.handler.doing(),
            self.waiting.system_call,
            self.waiting.wait_channel,
        );
        let mut fields = vec![
            (APP_ID, self.app_id.to_owned()),
            (UNANSWERED_MS, milliseconds),
            (ANSWERED, if answered { "yes" } else { "no" }.to_owned()),
            (HANDLER, self.handler.word().to_owned()),
            (SYSTEM_CALL, self.waiting.system_call.clone()),
            (WAIT_CHANNEL, self.waiting.wait_channel.clone()),
        ];
        if let Some(file) = &self.waiting.file {
            fields.push((FILE_KIND, file.kind.clone()));
            fields.extend(
                file.file_system
                    .as_ref()
                    .map(|file_system| (FILE_SYSTEM, file_system.clone())),
            );
        }
        (message, fields)
    }
}

/// Marks `handler`'s work on `watchdog`, the main loop's ([`Watchdog::dispatching`]):
/// where it opened a wait, the loop answers as it next returns.
pub(crate) fn dispatching(watchdog: &Rc<Watchdog>, handler: Handler) {
    if watchdog.dispatching(handler) {
        answer(watchdog);
    }
}

thread_local! {
    /// The watchdog of the main loop this thread runs, where one watches
    /// it ([`watch_main_loop`]).
    static MAIN_LOOP: RefCell<Option<Rc<Watchdog>>> = const { RefCell::new(None) };
}

/// Makes `watchdog` the watchdog of the main loop this thread runs -- the
/// one the kit's marks outside a window, a worker's report, go to
/// (`mark`) --, or none: the one before, returned. The kit's application
/// makes its own the main loop's as it starts up; a test, one that says to
/// it.
#[must_use = "the watchdog before, which stops as it is dropped where nothing else holds it"]
pub fn watch_main_loop(watchdog: Option<Rc<Watchdog>>) -> Option<Rc<Watchdog>> {
    MAIN_LOOP.with(|main_loop| main_loop.replace(watchdog))
}

/// Marks `handler`'s work on the watchdog of the main loop this thread
/// runs ([`dispatching`]); where none watches it -- a test's main loop, a
/// program of no application --, nothing.
pub(crate) fn mark(handler: Handler) {
    if let Some(watchdog) = MAIN_LOOP.with(|main_loop| main_loop.borrow().clone()) {
        dispatching(&watchdog, handler);
    }
}

/// Asks the main loop to tell `watchdog` it returned, as it next does: an
/// idle at `G_PRIORITY_HIGH`, dispatched before any other source.
fn answer(watchdog: &Rc<Watchdog>) {
    let watchdog = Rc::clone(watchdog);
    let _source = glib::idle_add_local_full(glib::Priority::HIGH, move || {
        watchdog.returned();
        glib::ControlFlow::Break
    });
}

/// The name each of the watchdog's controllers of a window carries, by
/// which a test finds them among the app's.
pub const CONTROLLER: &str = "atomos-watchdog";

/// Marks on `watchdog` the input that reaches `window` -- a key, a button
/// or a touch pressed or released, a scroll -- as its capture phase
/// begins, before any widget of the app's hears it, letting it go on; and
/// each frame of it, as its frame clock begins to paint -- the clock of
/// each surface the window is realized with --, and each frame drawn,
/// which starts the app ([`Watchdog::drawn`]). The kit's application
/// watches each window of its own so; a test, a window with a watchdog
/// that says to it.
pub fn watch_window(window: &gtk::Window, watchdog: &Rc<Watchdog>) {
    let keys = gtk::EventControllerKey::new();
    let marking = Rc::clone(watchdog);
    keys.connect_key_pressed(move |_, _, _, _| {
        dispatching(&marking, Handler::Key);
        glib::Propagation::Proceed
    });
    let marking = Rc::clone(watchdog);
    keys.connect_key_released(move |_, _, _, _| dispatching(&marking, Handler::Key));
    let presses = gtk::GestureClick::new();
    presses.set_button(0);
    let marking = Rc::clone(watchdog);
    presses.connect_pressed(move |gesture, _, _, _| {
        dispatching(&marking, pressed_by(gesture.current_sequence().is_some()));
    });
    let marking = Rc::clone(watchdog);
    presses.connect_released(move |gesture, _, _, _| {
        dispatching(&marking, pressed_by(gesture.current_sequence().is_some()));
    });
    let scrolls = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::BOTH_AXES);
    let marking = Rc::clone(watchdog);
    scrolls.connect_scroll(move |_, _, _| {
        dispatching(&marking, Handler::Scroll);
        glib::Propagation::Proceed
    });
    for controller in [
        keys.upcast::<gtk::EventController>(),
        presses.upcast(),
        scrolls.upcast(),
    ] {
        controller.set_name(Some(CONTROLLER));
        controller.set_propagation_phase(gtk::PropagationPhase::Capture);
        window.add_controller(controller);
    }
    // Realized already, its clock is watched now; realized again, the new
    // surface's clock too.
    let _watched = watch_frames(window, watchdog);
    let drawing = Rc::clone(watchdog);
    window.connect_realize(move |window| {
        let _watched = watch_frames(window, &drawing);
    });
}

/// Marks each frame of `window` on `watchdog` as its frame clock begins to
/// paint, and tells it each frame drawn; `None` where the window has no
/// clock yet, unrealized.
fn watch_frames(window: &gtk::Window, watchdog: &Rc<Watchdog>) -> Option<()> {
    let clock = window.frame_clock()?;
    let marking = Rc::clone(watchdog);
    clock.connect_before_paint(move |_| dispatching(&marking, Handler::Frame));
    let started = Rc::clone(watchdog);
    clock.connect_after_paint(move |_| started.drawn());
    Some(())
}

/// The handler of a press or a release: a touch's where a touch made it,
/// whose sequence the gesture follows, a button's otherwise.
const fn pressed_by(touch: bool) -> Handler {
    if touch {
        Handler::Touch
    } else {
        Handler::Button
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read as _, Write as _};
    use std::sync::Arc;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread;
    use std::time::Duration;

    use atomos_journal::entry::Entry;
    use atomos_journal::message::desktop::{MAIN_LOOP_DID_NOT_ANSWER, UNANSWERED, UNANSWERED_LONG};
    use atomos_journal::{Journal, Priority};
    use atomos_syscall::thread::gettid;
    use atomos_syscall_process::process::Pid;
    use atomos_testkit::timeout::Timeout;

    use super::{
        FileType, Handler, Next, OpenFile, State, Wait, Waiting, Watchdog, kind_of, pressed_by,
    };

    /// An entry as a test reads it back: its priority, its catalogue's
    /// message, its text and its fields by name.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Said {
        priority: Priority,
        identity: Option<&'static str>,
        message: String,
        fields: Vec<(String, String)>,
    }

    impl Said {
        /// The value of its field `name`.
        fn field(&self, name: &str) -> Option<&str> {
            self.fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value.as_str())
        }

        /// How long it says the app did not answer.
        fn unanswered(&self) -> Duration {
            Duration::from_millis(
                self.field("ATOMOS_UNANSWERED_MS")
                    .and_then(|milliseconds| milliseconds.parse().ok())
                    .expect("a length"),
            )
        }
    }

    /// A journal that hands each entry to the test.
    struct Recorder(Sender<Said>);

    impl Journal for Recorder {
        fn record(&mut self, entry: &Entry<'_>) {
            let _ = self.0.send(Said {
                priority: entry.priority,
                identity: entry.identity.map(|message| message.name),
                message: entry.message.to_owned(),
                fields: entry
                    .fields
                    .iter()
                    .map(|field| (field.name().word().to_owned(), field.value().to_owned()))
                    .collect(),
            });
        }
    }

    /// The next entry said, within the answer's bound.
    fn next(said: &Receiver<Said>) -> Said {
        said.recv_timeout(Timeout::Answer.duration())
            .expect("an entry within the bound")
    }

    /// A main loop, a thread of its own, that marks a key and, `marked`,
    /// a worker's report within it, then blocks reading a pipe until the
    /// test writes it, and returns: the two entries its watchdog says, as
    /// it hangs and as it answers.
    fn a_hang_on_a_pipe(marked: bool) -> (Said, Said) {
        let (said, heard) = mpsc::channel();
        let (mut reader, mut writer) = io::pipe().expect("a pipe");
        let (main_tid, main_is) = mpsc::channel();
        let (watchdog_to, watchdog_is) = mpsc::channel::<Arc<Watchdog>>();
        let main = thread::spawn(move || {
            main_tid.send(gettid().expect("its ID")).expect("told");
            let watchdog = watchdog_is.recv().expect("its watchdog");
            assert!(watchdog.dispatching(Handler::Key));
            if marked {
                assert!(!watchdog.dispatching(Handler::WorkerReport));
            }
            let mut byte = [0];
            reader.read_exact(&mut byte).expect("the test's byte");
            watchdog.returned();
        });
        let tid = main_is.recv().expect("the main thread's ID");
        let watchdog =
            Arc::new(Watchdog::start("org.example.Hangs", tid, Recorder(said)).expect("started"));
        watchdog.drawn();
        watchdog_to.send(Arc::clone(&watchdog)).expect("handed");
        let hanging = next(&heard);
        writer.write_all(&[1]).expect("the byte");
        main.join().expect("the main thread");
        let answered = next(&heard);
        (hanging, answered)
    }

    /// Whether `said` says the app hung handling a worker's report, its
    /// main thread reading a pipe -- one on no mount, of no file system:
    /// what a hang in a worker's report is.
    fn hung_in_a_report_reading_a_pipe(said: &Said) -> bool {
        said.field("ATOMOS_HANDLER") == Some("worker-report")
            && said.field("ATOMOS_SYSTEM_CALL") == Some("read")
            && said.field("ATOMOS_FILE_KIND") == Some("pipe")
            && said.field("ATOMOS_FILE_SYSTEM").is_none()
    }

    /// Verifies: R16.5. Technique: scenario. Oracle: observation.
    ///
    /// A handler that blocks on a pipe: as the quarter second passes, the
    /// watchdog says, while the loop still hangs, the handler marked and
    /// the read the kernel says the main thread waits in, on its file; as
    /// the loop returns, how long it did not answer.
    #[test]
    fn a_main_loop_that_blocks_is_said_with_its_handler_and_the_call_it_waits_in() {
        let (hanging, answered) = a_hang_on_a_pipe(true);
        assert!(hung_in_a_report_reading_a_pipe(&hanging), "{hanging:?}");
        assert_eq!(hanging.identity, Some(MAIN_LOOP_DID_NOT_ANSWER.name));
        assert_eq!(hanging.priority, Priority::Notice);
        assert_eq!(hanging.field("ATOMOS_ANSWERED"), Some("no"));
        assert_eq!(hanging.field("ATOMOS_APP_ID"), Some("org.example.Hangs"));
        assert!(hanging.unanswered() >= UNANSWERED, "{hanging:?}");
        assert!(
            hanging
                .message
                .starts_with("org.example.Hangs did not answer for ")
                && hanging.message.contains(
                    " ms, and has not answered yet: handling a worker's report, waiting in read ("
                ),
            "{hanging:?}"
        );
        assert!(hung_in_a_report_reading_a_pipe(&answered), "{answered:?}");
        assert_eq!(answered.field("ATOMOS_ANSWERED"), Some("yes"));
        assert!(
            answered.unanswered() >= hanging.unanswered(),
            "{answered:?}"
        );
    }

    /// Verifies: R16.5. Technique: scenario. Oracle: observation.
    ///
    /// The breaker of the test above: the handler's own mark left out, the
    /// hang is said with the work marked before it, the key, and the
    /// test's oracle refuses it.
    #[test]
    fn a_hang_without_its_handler_s_mark_is_said_with_the_work_marked_before() {
        let (hanging, answered) = a_hang_on_a_pipe(false);
        assert!(!hung_in_a_report_reading_a_pipe(&hanging), "{hanging:?}");
        assert_eq!(hanging.field("ATOMOS_HANDLER"), Some("key"));
        assert_eq!(answered.field("ATOMOS_HANDLER"), Some("key"));
    }

    /// Verifies: R16.5. Technique: state-transition. Oracle: specification.
    ///
    /// Before the app's first frame, a mark opens nothing: that is its
    /// start. Then a mark opens a wait where none is open, and within one
    /// opens none; the loop's return ends it, a second return ends nothing,
    /// and the next mark opens another. Stopped, the watchdog stops once,
    /// and a mark opens no wait any more: none would be answered.
    #[test]
    fn a_wait_opens_at_the_first_mark_after_the_loop_returned() {
        let (said, heard) = mpsc::channel();
        let watchdog = Watchdog::start(
            "org.example.Quick",
            gettid().expect("its ID"),
            Recorder(said),
        )
        .expect("started");
        assert!(!watchdog.dispatching(Handler::Frame));
        watchdog.returned();
        watchdog.drawn();
        assert!(watchdog.dispatching(Handler::Frame));
        assert!(!watchdog.dispatching(Handler::Key));
        assert!(!watchdog.dispatching(Handler::WorkerReport));
        watchdog.returned();
        watchdog.returned();
        assert!(watchdog.dispatching(Handler::Scroll));
        watchdog.returned();
        watchdog.stop();
        watchdog.stop();
        assert!(!watchdog.dispatching(Handler::Key), "stopped");
        drop(watchdog);
        // Its thread ended, and the waits under a quarter second said
        // nothing.
        assert!(heard.recv().is_err());
    }

    /// Verifies: R16.5. Technique: partition. Oracle: specification.
    ///
    /// What `proc(5)` says of a thread, each kind of answer: a call on a
    /// descriptor names its file; a call on none names none; a call the
    /// table has no name for is said by its number; outside a call, and
    /// running, it is in none; a function slept in is named, none where
    /// `wchan` says nought.
    #[test]
    fn what_the_kernel_says_a_thread_waits_in_is_read_with_its_file() {
        let file = |descriptor: u64| {
            Some(OpenFile {
                kind: format!("descriptor {descriptor}"),
                file_system: None,
            })
        };
        assert_eq!(
            Waiting::read(
                "0 0xb 0x7ffd 0x1 0x0 0x0 0x0 0x7ffc 0x7f00\n",
                "pipe_read",
                file
            ),
            Waiting {
                system_call: "read".to_owned(),
                wait_channel: "pipe_read".to_owned(),
                file: Some(OpenFile {
                    kind: "descriptor 11".to_owned(),
                    file_system: None,
                }),
            }
        );
        assert_eq!(
            Waiting::read(
                "202 0x7f00 0x80 0x2 0x0 0x0 0x0 0x7ffc 0x7f00\n",
                "futex_wait_queue\n",
                file
            ),
            Waiting {
                system_call: "futex".to_owned(),
                wait_channel: "futex_wait_queue".to_owned(),
                file: None,
            }
        );
        assert_eq!(
            Waiting::read("999 0x1 0x0 0x0 0x0 0x0 0x0 0x7ffc 0x7f00\n", "0", file),
            Waiting {
                system_call: "999".to_owned(),
                wait_channel: "none".to_owned(),
                file: None,
            }
        );
        for outside in ["-1 0x7ffc 0x7f00\n", "running\n", ""] {
            assert_eq!(
                Waiting::read(outside, "0", file),
                Waiting {
                    system_call: "none".to_owned(),
                    wait_channel: "none".to_owned(),
                    file: None,
                },
                "{outside:?}"
            );
        }
    }

    /// Verifies: R16.5. Technique: fault-injection. Oracle: specification.
    ///
    /// A main thread that is gone has nothing to be read: the kernel's
    /// files of it are not there, and the watchdog says the hang in no
    /// call. Its ID is beyond the kernel's highest (`pid_max`, at most
    /// 2^22), which no thread ever has: a thread joined could give its ID
    /// to another test's at once.
    #[test]
    fn a_main_thread_gone_is_said_in_no_call() {
        let gone = Pid::from_raw(i32::MAX).expect("an ID");
        assert!(Waiting::of(gone).is_err());
        let (said, heard) = mpsc::channel();
        let watchdog = Watchdog::start("org.example.Gone", gone, Recorder(said)).expect("started");
        watchdog.drawn();
        assert!(watchdog.dispatching(Handler::Touch));
        let hanging = next(&heard);
        assert_eq!(hanging.field("ATOMOS_SYSTEM_CALL"), Some("none"));
        assert_eq!(hanging.field("ATOMOS_WAIT_CHANNEL"), Some("none"));
        assert_eq!(hanging.field("ATOMOS_HANDLER"), Some("touch"));
        assert_eq!(hanging.field("ATOMOS_FILE_KIND"), None);
        assert_eq!(hanging.field("ATOMOS_FILE_SYSTEM"), None);
        // Stopped while the loop hangs: the thread ends without an answer.
        drop(watchdog);
    }

    /// Verifies: R16.5. Technique: partition. Oracle: specification.
    #[test]
    fn a_hang_of_a_second_is_a_warning_and_each_handler_has_its_word() {
        let (sent, long) = mpsc::channel();
        let mut recorder = Recorder(sent);
        let waiting = Waiting {
            system_call: "fsync".to_owned(),
            wait_channel: "zil_commit".to_owned(),
            file: Some(OpenFile {
                kind: "regular file".to_owned(),
                file_system: Some("zfs".to_owned()),
            }),
        };
        let hang = super::Hang {
            app_id: "org.example.Long",
            handler: Handler::Button,
            waiting: &waiting,
        };
        hang.say(&mut recorder, UNANSWERED_LONG, true);
        let said = long.recv().expect("said");
        assert_eq!(said.priority, Priority::Warning);
        assert_eq!(
            said.message,
            "org.example.Long did not answer for 1000 ms, then answered: handling a button, \
             waiting in fsync (zil_commit) on a regular file of zfs"
        );
        assert_eq!(said.field("ATOMOS_FILE_KIND"), Some("regular file"));
        assert_eq!(said.field("ATOMOS_FILE_SYSTEM"), Some("zfs"));
        let words: Vec<(&str, &str)> = [
            Handler::Key,
            Handler::Button,
            Handler::Scroll,
            Handler::Touch,
            Handler::Frame,
            Handler::WorkerReport,
        ]
        .into_iter()
        .map(|handler| (handler.word(), handler.doing()))
        .collect();
        assert_eq!(
            words,
            [
                ("key", "handling a key"),
                ("button", "handling a button"),
                ("scroll", "handling a scroll"),
                ("touch", "handling a touch"),
                ("frame", "drawing a frame"),
                ("worker-report", "handling a worker's report"),
            ]
        );
    }

    /// Verifies: R16.5. Technique: partition. Oracle: specification.
    ///
    /// A press or a release is a touch's where a touch made it, a
    /// button's otherwise.
    #[test]
    fn a_press_is_marked_as_a_touch_or_a_button() {
        assert_eq!(pressed_by(true), Handler::Touch);
        assert_eq!(pressed_by(false), Handler::Button);
    }

    /// Verifies: R16.5. Technique: partition. Oracle: specification.
    ///
    /// What a descriptor is open on, each kind of file: a regular file, a
    /// directory, a pipe, a socket and a character device, by the
    /// kernel's type of it; an anonymous inode by the kernel's own name;
    /// nothing said, unknown. Its file system is the type the mount table
    /// gives the mount `fdinfo` names, none where no mount is that one.
    #[test]
    fn a_descriptor_is_said_by_its_kind_and_its_file_system_alone() {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::net::UnixStream;

        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("notes.txt");
        let regular = std::fs::File::create(&path).expect("a file");
        let folder = std::fs::File::open(directory.path()).expect("the directory");
        let (pipe, _writer) = io::pipe().expect("a pipe");
        let (socket, _other) = UnixStream::pair().expect("a socket pair");
        let null = std::fs::File::open("/dev/null").expect("the null device");
        let kind = |descriptor: i32| {
            OpenFile::of(u64::try_from(descriptor).expect("a descriptor"))
                .expect("open")
                .kind
        };
        assert_eq!(kind(regular.as_raw_fd()), "regular file");
        assert_eq!(kind(folder.as_raw_fd()), "directory");
        assert_eq!(kind(pipe.as_raw_fd()), "pipe");
        assert_eq!(kind(socket.as_raw_fd()), "socket");
        assert_eq!(kind(null.as_raw_fd()), "character device");
        let of_regular =
            OpenFile::of(u64::try_from(regular.as_raw_fd()).expect("a descriptor")).expect("open");
        assert!(
            of_regular
                .file_system
                .as_ref()
                .is_some_and(|file_system| !file_system.contains('/')),
            "{of_regular:?}"
        );
        assert_eq!(
            OpenFile::of(u64::try_from(pipe.as_raw_fd()).expect("a descriptor"))
                .expect("open")
                .file_system,
            None
        );
        assert_eq!(OpenFile::of(u64::from(u32::MAX)), None, "not open");
        // Each type the kernel's mode says, a block device's and none
        // among them, which no descriptor of a test can be open on.
        for (file_type, said) in [
            (FileType::RegularFile, "regular file"),
            (FileType::Directory, "directory"),
            (FileType::Fifo, "pipe"),
            (FileType::Socket, "socket"),
            (FileType::CharacterDevice, "character device"),
            (FileType::BlockDevice, "block device"),
            (FileType::Symlink, "unknown"),
            (FileType::Unknown, "unknown"),
        ] {
            assert_eq!(kind_of(file_type), said, "{file_type:?}");
            assert_eq!(
                OpenFile::read("/dev/sda", Some(file_type), "", &[]).kind,
                said,
                "{file_type:?}"
            );
        }
        assert_eq!(
            OpenFile::read("anon_inode:[eventfd]", None, "", &[]),
            OpenFile {
                kind: "anon_inode:[eventfd]".to_owned(),
                file_system: None,
            }
        );
        let mounts = atomos_mounts::read(
            b"26 1 0:5 / /dev rw,nosuid - devtmpfs udev rw\n\
              27 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n",
        )
        .expect("a mount table");
        assert_eq!(
            OpenFile::read(
                "/home/ada/notes.txt",
                None,
                "pos:\t0\nmnt_id:\t27\n",
                &mounts
            ),
            OpenFile {
                kind: "unknown".to_owned(),
                file_system: Some("ext4".to_owned()),
            }
        );
        assert_eq!(
            OpenFile::read("/x", None, "mnt_id:\t99\n", &mounts).file_system,
            None,
            "a mount not listed"
        );
    }

    /// Verifies: R16.5. Technique: scenario. Oracle: observation.
    ///
    /// A main loop that blocks reading a named pipe whose path holds a
    /// word of a person's document: the hang is said with the pipe's kind
    /// and its file system, and neither its message nor any field holds
    /// the word or the path (decision 0160: an app's logs are personal
    /// detail).
    #[test]
    fn a_hang_on_a_file_says_its_kind_and_never_its_path_or_name() {
        const MARKER: &str = "Kuendigungsschreiben";
        let directory = tempfile::Builder::new()
            .prefix(MARKER)
            .tempdir()
            .expect("a directory");
        let fifo = directory.path().join(format!("{MARKER}.odt"));
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            &fifo,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a named pipe");
        let (said, heard) = mpsc::channel();
        let (main_tid, main_is) = mpsc::channel();
        let (watchdog_to, watchdog_is) = mpsc::channel::<Arc<Watchdog>>();
        let reading = fifo.clone();
        let main = thread::spawn(move || {
            // Read and write, so that opening it waits for no writer.
            let mut pipe = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&reading)
                .expect("the named pipe");
            main_tid.send(gettid().expect("its ID")).expect("told");
            let watchdog = watchdog_is.recv().expect("its watchdog");
            assert!(watchdog.dispatching(Handler::Key));
            let mut byte = [0];
            pipe.read_exact(&mut byte).expect("the test's byte");
            watchdog.returned();
        });
        let tid = main_is.recv().expect("the main thread's ID");
        let watchdog =
            Arc::new(Watchdog::start("org.example.Saves", tid, Recorder(said)).expect("started"));
        watchdog.drawn();
        watchdog_to.send(Arc::clone(&watchdog)).expect("handed");
        let hanging = next(&heard);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&fifo)
            .and_then(|mut writer| writer.write_all(&[1]))
            .expect("the byte");
        main.join().expect("the main thread");
        let answered = next(&heard);
        for said in [&hanging, &answered] {
            assert_eq!(said.field("ATOMOS_SYSTEM_CALL"), Some("read"), "{said:?}");
            assert_eq!(said.field("ATOMOS_FILE_KIND"), Some("pipe"), "{said:?}");
            assert!(said.field("ATOMOS_FILE_SYSTEM").is_some(), "{said:?}");
            let everything = std::iter::once(said.message.as_str())
                .chain(said.fields.iter().map(|(_, value)| value.as_str()))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(!everything.contains(MARKER), "{everything}");
            assert!(
                !everything.contains(&*directory.path().to_string_lossy()),
                "{everything}"
            );
        }
    }

    /// Verifies: R16.5, R22.5. Technique: state-transition. Oracle: specification.
    ///
    /// The watchdog's thread is woken from idle and at a watched wait's end
    /// alone: a hundred waits opened and ended in a row wake it once at the
    /// most, from idle; and a wait
    /// that opens while it sleeps for an earlier one is said as it reaches
    /// a quarter second, with its own handler, while it still hangs.
    #[test]
    fn the_thread_wakes_from_idle_and_at_the_quarter_second_alone() {
        use std::time::Instant;

        let (said, heard) = mpsc::channel();
        let watchdog = Watchdog::start(
            "org.example.Busy",
            gettid().expect("its ID"),
            Recorder(said),
        )
        .expect("started");
        watchdog.drawn();
        let told = || watchdog.shared.lock().told;
        let before = told();
        for _ in 0..100 {
            assert!(watchdog.dispatching(Handler::Frame));
            watchdog.returned();
        }
        // Woken from idle at most once -- where it was idle as the first
        // opened --; none of the waits' ends, none watched, woke it.
        assert!(told() - before <= 1, "woken {} times", told() - before);
        // A wait opened while the thread sleeps for an earlier one: said
        // with its own handler once it is a quarter second old.
        assert!(watchdog.dispatching(Handler::Frame));
        watchdog.returned();
        let opened = Instant::now();
        assert!(watchdog.dispatching(Handler::Scroll));
        let hanging = next(&heard);
        assert!(opened.elapsed() >= UNANSWERED, "said as it reached it");
        assert_eq!(hanging.field("ATOMOS_HANDLER"), Some("scroll"));
        assert_eq!(hanging.field("ATOMOS_ANSWERED"), Some("no"));
        assert!(hanging.unanswered() >= UNANSWERED, "{hanging:?}");
        // The watched wait's end wakes it, once.
        let before = told();
        watchdog.returned();
        assert_eq!(told() - before, 1, "woken at the watched wait's end");
        let answered = next(&heard);
        assert_eq!(answered.field("ATOMOS_ANSWERED"), Some("yes"));
    }

    /// Verifies: R16.5. Technique: boundary. Oracle: specification.
    ///
    /// The bound a hang is said within, as the thread reads the state at any
    /// time: a sleep that ends as the wait open -- or, where none is, the
    /// last one opened -- is a quarter second old, never longer; the wait
    /// open said from then; idle where none is open and the last one is
    /// past it. A wait that opens while the thread sleeps for an earlier one
    /// is said at its own quarter second, not later.
    #[test]
    fn a_hang_is_said_as_its_wait_reaches_a_quarter_second_never_later() {
        use std::time::Instant;

        let start = Instant::now();
        let at = |offset: Duration| start.checked_add(offset).expect("an instant");
        let fifth = UNANSWERED / 5;
        let tenth = UNANSWERED / 10;
        let frame = Wait {
            number: 1,
            since: start,
            handler: Handler::Frame,
        };
        let mut state = State {
            wait: Some(frame),
            opened: 1,
            last_opened: Some(start),
            ..State::default()
        };
        assert_eq!(state.next(start), Next::Sleep(UNANSWERED));
        assert_eq!(state.next(at(fifth * 2)), Next::Sleep(fifth * 3));
        assert_eq!(state.next(at(UNANSWERED)), Next::Say(frame));
        // The frame ends at two fifths: the thread sleeps on until its
        // quarter second, not woken.
        state.wait = None;
        assert_eq!(state.next(at(fifth * 2)), Next::Sleep(fifth * 3));
        // A scroll opens at three fifths, while it sleeps; waking at the
        // frame's quarter second, it sleeps until the scroll's, and says it
        // then.
        let scroll = Wait {
            number: 2,
            since: at(fifth * 3),
            handler: Handler::Scroll,
        };
        state.wait = Some(scroll);
        state.opened = 2;
        state.last_opened = Some(scroll.since);
        for step in 0..10 {
            assert_eq!(
                state.next(at(fifth * 3 + tenth * step)),
                Next::Sleep(tenth * (10 - step)),
                "{step} tenths into the scroll"
            );
        }
        assert_eq!(state.next(at(fifth * 3 + UNANSWERED)), Next::Say(scroll));
        // The scroll ends; past its quarter second, the thread is idle.
        state.wait = None;
        assert_eq!(state.next(at(fifth * 3 + UNANSWERED)), Next::Idle);
        assert_eq!(State::default().next(start), Next::Idle, "none opened");
    }
}
