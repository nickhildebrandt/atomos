// SPDX-License-Identifier: Apache-2.0

//! The person's service, in the test's process: each method of its
//! interface in each state a piece of work can be in, who sees and acts
//! on which work, the folders it is handed and keeps in the service
//! manager's store, its start over the journals another run left -- the
//! owner's Q-629 table, case by case, with the notification that asks the
//! person -- and, on a bus of the test's own (`atomos_testkit::bus`), who
//! it answers, what it tells those that watch, and that work goes on when
//! the app that asked for it is gone.
//!
//! Each job runs on the real disk, beneath the folders handed, in the
//! test's process rather than a helper ([`Gated`]), with its start and
//! two of its calls held closed until the test opens them: a copy runs as
//! long as a test needs it to, and finishes as long as it needs it to,
//! without a test that races the copy. The helper itself is the program
//! tests' and the confinement tests' (`tests/program.rs`,
//! `tests/confined.rs`).

mod common;

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Flags, Kind as MessageKind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::{Array, Value};
use atomos_event_loop::{EventLoop, Ping, Signals, make_ping};
use atomos_journal::message::operations::OPERATIONS_WORK_FOUND;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_operations::copying::{self, Task};
use atomos_operations::interface::{self, CHANGED, INTERFACE, NAME, PATH, REMOVED};
use atomos_operations::journal::{Boot, Identity, Outcome, Owner, Record};
use atomos_operations::running::{self, Handed, Ran, Request, Runner};
use atomos_operations::service::{
    self, Caller, DISCARD, NOTIFICATIONS, NOTIFICATIONS_PATH, Places, RESUME, SHOW, Service,
    Setting, Store, WATCHERS, WATCHERS_OF_A_CALLER, WORKS, stored,
};
use atomos_operations::serving;
use atomos_operations::storage::{Anchored, Copied, Entry, Rename, Storage};
use atomos_operations::work::{Conflict, Work};
use atomos_syscall::net::RecvFlags;
use atomos_systemd_client::unit::UnitPath;
use atomos_testkit::bus::{Bus, Service as StandIn};
use atomos_testkit::changed::Changed;
use atomos_testkit::timeout::Timeout;
use tempfile::TempDir;

use common::places::{directory, opened, proven};

const APP: &str = "de.ts13.atomos.Files";
const PHOTOS: &str = "de.ts13.atomos.Photos";
const BOOT: Boot = Boot([9; 16]);
const EARLIER: Boot = Boot([8; 16]);

/// How long a run, the bus and each answer are waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// Where every change a test waits for is told (CONTRIBUTING.md §5d rule
/// 44): each step of a gated job, and each end of a run the service is
/// pinged by. One for the test's process: a change of another test's only
/// has a waiter look again.
static TOLD: LazyLock<Changed> = LazyLock::new(Changed::new);

/// Where the test's callers run unless a test says otherwise: a shell a
/// terminal started, the person's own.
const HOST: &str = "app.slice/app-atomos-console-shell-0123456789abcdef0123456789abcdef.service";

/// The jobs, run in the test's process on the folders handed, with the
/// calls named in `closed` held until the test opens them -- `start`,
/// which holds a job before it begins, `copy_file`, which holds a copy
/// running, and `sync`, which holds it finishing: the sync of its
/// finishing step alone, not a checkpoint's while it writes, which its
/// barrier takes as often as it likes -- and the next runs
/// broken, as a helper that crashes breaks them, each saying why as
/// `broken` says, in turn.
#[derive(Debug, Default)]
struct Gated {
    closed: Mutex<BTreeSet<&'static str>>,
    opened: Condvar,
    broken: Mutex<VecDeque<String>>,
    /// The next runs broken once they ended and recorded it, in turn.
    broken_after: Mutex<VecDeque<String>>,
}

impl Gated {
    fn closed(&self) -> MutexGuard<'_, BTreeSet<&'static str>> {
        self.closed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn close(&self, call: &'static str) {
        self.closed().insert(call);
    }

    fn open(&self, call: &'static str) {
        self.closed().remove(call);
        self.opened.notify_all();
    }

    /// A next run broken, saying `why`.
    fn break_next(&self, why: &str) {
        self.broken
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(why.to_owned());
    }

    /// A next run broken once it ended and recorded its end, saying `why`.
    fn break_after_next(&self, why: &str) {
        self.broken_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(why.to_owned());
    }

    /// Waits while `call` is closed, and as long as a test is waited for
    /// at the most.
    fn pass(&self, call: &'static str) {
        TOLD.tell();
        let started = Instant::now();
        let mut closed = self.closed();
        while closed.contains(call) && started.elapsed() < PATIENCE {
            closed = self
                .opened
                .wait_timeout(closed, PATIENCE)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

impl Runner for Gated {
    fn run(&self, handed: &Handed<'_>, request: &Request, control: &copying::Control) -> Ran {
        self.pass("start");
        if let Some(why) = self
            .broken
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
        {
            return Ran::Broken(why);
        }
        let state = running::state_of(handed.journal).expect("a journal");
        let storage = running::anchored(handed, &state).expect("held");
        let end = copying::run(
            &Task {
                storage: &Through {
                    gated: self,
                    storage,
                    control,
                },
                journal: Path::new(running::JOURNAL),
                state: &state,
                boot: request.boot,
                control,
                settings: request.settings,
            },
            request.resumed,
        );
        match self
            .broken_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
        {
            Some(why) => Ran::Broken(why),
            None => Ran::Ended(end),
        }
    }
}

/// The folders handed, through the gates.
struct Through<'a> {
    gated: &'a Gated,
    storage: Anchored,
    /// The run's own, which says when it is finishing.
    control: &'a copying::Control,
}

impl Storage for Through<'_> {
    fn entry(&self, path: &Path) -> Result<Entry, io::Error> {
        self.storage.entry(path)
    }
    fn identity(&self, path: &Path) -> Result<Identity, io::Error> {
        self.storage.identity(path)
    }
    fn names(&self, path: &Path) -> Result<Vec<OsString>, io::Error> {
        self.storage.names(path)
    }
    fn link_target(&self, path: &Path) -> Result<PathBuf, io::Error> {
        self.storage.link_target(path)
    }
    fn make_folder(&self, path: &Path) -> Result<(), io::Error> {
        let done = self.storage.make_folder(path);
        TOLD.tell();
        done
    }
    fn make_file(&self, path: &Path) -> Result<Entry, io::Error> {
        let done = self.storage.make_file(path);
        TOLD.tell();
        done
    }
    fn make_link(&self, target: &Path, path: &Path) -> Result<(), io::Error> {
        let done = self.storage.make_link(target, path);
        TOLD.tell();
        done
    }
    fn copy_file(
        &self,
        from: &Path,
        to: &Path,
        offset: u64,
        progress: &mut dyn FnMut(u64) -> bool,
    ) -> Result<Copied, io::Error> {
        self.gated.pass("copy_file");
        let done = self.storage.copy_file(from, to, offset, progress);
        TOLD.tell();
        done
    }
    fn keep(&self, path: &Path, entry: &Entry) -> Result<(), io::Error> {
        let done = self.storage.keep(path, entry);
        TOLD.tell();
        done
    }
    fn rename(&self, from: &Path, to: &Path, how: Rename) -> Result<(), io::Error> {
        let done = self.storage.rename(from, to, how);
        TOLD.tell();
        done
    }
    fn remove(&self, path: &Path) -> Result<(), io::Error> {
        let done = self.storage.remove(path);
        TOLD.tell();
        done
    }
    fn sync(&self, path: &Path) -> Result<(), io::Error> {
        // A checkpoint's sync, which the barrier takes each interval while
        // the copy writes, passes: only the finishing step's is held.
        if self.control.progress().finishing {
            self.gated.pass("sync");
        }
        let done = self.storage.sync(path);
        TOLD.tell();
        done
    }
    fn syncs_whole(&self, path: &Path) -> Result<bool, io::Error> {
        self.storage.syncs_whole(path)
    }
    fn sync_file(&self, path: &Path) -> Result<(), io::Error> {
        let done = self.storage.sync_file(path);
        TOLD.tell();
        done
    }
    fn append(&self, path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
        let done = self.storage.append(path, bytes);
        TOLD.tell();
        done
    }
}

/// The user the test runs as.
fn uid() -> u32 {
    atomos_syscall::process::getuid().as_raw()
}

/// A place of a test's own: a source tree, a destination folder, the
/// service's journals and the processes' files of a fake `/proc`, in
/// which the test's process runs in `group`, below the person's manager.
struct Place {
    root: TempDir,
}

impl Place {
    fn new(group: &str) -> Self {
        let root = directory();
        let album = root.path().join("src/album");
        fs::create_dir_all(album.join("inner")).expect("folders");
        fs::write(album.join("one"), b"one").expect("written");
        fs::write(album.join("inner/two"), vec![2; 4096]).expect("written");
        fs::create_dir_all(root.path().join("to")).expect("a destination");
        let place = Self { root };
        place.running_in(group);
        place
    }

    fn path(&self) -> &Path {
        self.root.path()
    }

    fn journals(&self) -> PathBuf {
        self.path().join("state/atomos/operations")
    }

    fn processes(&self) -> PathBuf {
        self.path().join("processes")
    }

    fn to(&self) -> PathBuf {
        self.path().join("to")
    }

    /// The test's process, as the fake `/proc` says, running in `group`.
    fn running_in(&self, group: &str) {
        let uid = uid();
        let process = self.processes().join(std::process::id().to_string());
        fs::create_dir_all(&process).expect("made");
        // A group from the root as it is; else one of the person's
        // manager's.
        let path = if group.starts_with('/') {
            group.to_owned()
        } else {
            format!("/user.slice/user-{uid}.slice/user@{uid}.service/{group}")
        };
        fs::write(process.join("cgroup"), format!("0::{path}\n")).expect("written");
    }

    /// A copy of the album into the destination.
    fn copy(&self) -> Work {
        common::works::copy(
            &[self.path().join("src/album")],
            self.to(),
            Conflict::Refuse,
        )
    }

    /// The folders of the copy, as the app hands them over: the
    /// destination and the proof that it may write there, then the folder
    /// the album is in.
    fn handed(&self) -> Vec<OwnedFd> {
        let mut handed = proven(&self.to());
        handed.push(opened(&self.path().join("src")));
        handed
    }

    /// The folders of the copy, as the service manager keeps them: the
    /// destination, then the folder the album is in.
    fn folders(&self) -> Vec<OwnedFd> {
        vec![opened(&self.to()), opened(&self.path().join("src"))]
    }

    /// The folders of work `id`, as the service manager hands them back:
    /// each under its name, newest first, as systemd's store does.
    fn kept(&self, id: &str) -> Vec<(String, OwnedFd)> {
        let mut kept: Vec<(String, OwnedFd)> = self
            .folders()
            .into_iter()
            .enumerate()
            .map(|(place, folder)| (stored(id, place), folder))
            .collect();
        kept.reverse();
        kept
    }

    /// What the destination holds, by name.
    fn copied(&self) -> Vec<String> {
        names(&self.to())
    }

    /// The journals' names.
    fn journal_names(&self) -> Vec<String> {
        if self.journals().is_dir() {
            names(&self.journals())
        } else {
            Vec::new()
        }
    }

    /// A journal of work `id` that holds `records`, as another run left
    /// it.
    fn journal(&self, id: u64, records: &[Record]) -> String {
        fs::create_dir_all(self.journals()).expect("made");
        let bytes: Vec<u8> = records
            .iter()
            .flat_map(|record| record.framed().expect("framed"))
            .collect();
        let name = format!("{id:016x}");
        fs::write(self.journals().join(format!("{name}.journal")), bytes).expect("written");
        name
    }

    /// The records of work `id`'s journal.
    fn records(&self, id: &str) -> Vec<Record> {
        let bytes = fs::read(self.journals().join(format!("{id}.journal"))).expect("read");
        atomos_operations::journal::read(&bytes)
            .expect("a journal")
            .records
    }
}

/// The names in `folder`, sorted.
fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder)
        .expect("listed")
        .map(|item| {
            item.expect("an item")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The begun record of a copy of `place`'s, in `boot`, of `owner`'s.
fn begun(place: &Place, boot: Boot, token: u64, owner: Owner) -> Record {
    Record::Begun {
        boot,
        token,
        owner,
        work: place.copy(),
    }
}

/// The app's own work's owner.
fn files() -> Owner {
    Owner::App(APP.to_owned())
}

/// The service at `place`, its jobs run by `runner`, its folders kept in
/// `store`, the ends of its runs pinged through `ping`.
fn service_pinged(
    place: &Place,
    runner: &Arc<Gated>,
    store: Store,
    boot: Boot,
    ping: Ping,
) -> Service<Gated> {
    Service::new(Setting {
        runner: Arc::clone(runner),
        places: Places {
            journals: place.journals(),
            processes: place.processes(),
        },
        store,
        boot,
        uid: uid(),
        barrier: Some(Duration::from_millis(20)),
        ping,
        serves: serves_photos,
    })
}

/// Whether the service of a test serves the app `app`: Photos alone.
fn serves_photos(app: &str) -> bool {
    app == PHOTOS
}

/// The service at `place`, its jobs run by `runner`, its folders kept in
/// `store`: the ends of its runs heard and told as a change (`TOLD`).
fn service_with(place: &Place, runner: &Arc<Gated>, store: Store, boot: Boot) -> Service<Gated> {
    service_pinged(place, runner, store, boot, heard())
}

/// The service at `place`, with no service manager to keep its folders.
fn service(place: &Place, runner: &Arc<Gated>, boot: Boot) -> Service<Gated> {
    service_with(place, runner, Store::default(), boot)
}

/// `member` of `interface` with `body`, declaring `descriptors`
/// descriptors, as the bus hands it over from `sender`: with its serial.
fn call_from(
    sender: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
    descriptors: usize,
) -> Message {
    let nulls = (0..descriptors)
        .map(|_| opened(Path::new("/dev/null")))
        .collect();
    let call = Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_sender(sender))
        .and_then(|call| call.with_body(body))
        .map(|call| call.with_fds(nulls))
        .expect("a call");
    Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read")
}

/// The reply's body, or the error's name.
fn replied(answer: &service::Answer) -> Result<Vec<Value>, String> {
    let reply = answer.messages.first().expect("a reply");
    match reply.kind() {
        MessageKind::MethodReturn => Ok(reply.body().expect("a body").to_vec()),
        _ => Err(reply
            .error_name()
            .map(ToString::to_string)
            .expect("an error")),
    }
}

/// `member` called with `body` and `descriptors` by `caller`: the answer.
/// The call declares three descriptors at the least, so that a body that
/// names some reads where fewer are handed.
fn answer_to(
    service: &mut Service<Gated>,
    caller: Caller,
    member: &str,
    body: Vec<Value>,
    descriptors: Vec<OwnedFd>,
) -> service::Answer {
    let call = call_from(":1.7", INTERFACE, member, body, descriptors.len().max(3));
    service.answer(&call, descriptors, Ok(caller))
}

/// `member` called with `body` and `descriptors` by `caller`: its reply's
/// body or its error's name.
fn ask_as(
    service: &mut Service<Gated>,
    caller: Caller,
    member: &str,
    body: Vec<Value>,
    descriptors: Vec<OwnedFd>,
) -> Result<Vec<Value>, String> {
    replied(&answer_to(service, caller, member, body, descriptors))
}

/// `member` called with `body` by the app, handing nothing.
fn ask(service: &mut Service<Gated>, member: &str, body: Vec<Value>) -> Result<Vec<Value>, String> {
    ask_as(service, app(), member, body, Vec::new())
}

/// The app the tests' work is of.
fn app() -> Caller {
    Caller::App(APP.to_owned())
}

/// A copy of `place`'s asked for by `caller`: its id.
fn copy_as(service: &mut Service<Gated>, caller: Caller, place: &Place) -> String {
    let body = ask_as(
        service,
        caller,
        "Copy",
        interface::written(&place.copy()),
        place.handed(),
    )
    .expect("started");
    body[0].string().expect("an id").to_owned()
}

/// A copy of `place`'s asked for by the app: its id.
fn copy(service: &mut Service<Gated>, place: &Place) -> String {
    copy_as(service, app(), place)
}

/// Work `id` resumed by the app, its folders handed again.
fn resume(service: &mut Service<Gated>, place: &Place, id: &str) -> Result<Vec<Value>, String> {
    ask_as(
        service,
        app(),
        "Resume",
        interface::resumed(id, 1),
        place.handed(),
    )
}

/// Work `id` discarded by the app, its destination handed again.
fn discard(service: &mut Service<Gated>, place: &Place, id: &str) -> Result<Vec<Value>, String> {
    ask_as(
        service,
        app(),
        "Discard",
        interface::discarded(id),
        proven(&place.to()),
    )
}

/// Each piece of work as a list says it: its id, its state and its
/// detail.
fn read_list(list: &Value) -> Vec<(String, String, String)> {
    list.array()
        .expect("an array")
        .items()
        .iter()
        .map(|item| {
            let fields = item.fields().expect("a struct");
            let text = |index: usize| fields[index].string().expect("a text").to_owned();
            (text(0), text(3), text(6))
        })
        .collect()
}

/// What `caller` is listed.
fn listed_to(service: &mut Service<Gated>, caller: Caller) -> Vec<(String, String, String)> {
    read_list(&ask_as(service, caller, "List", Vec::new(), Vec::new()).expect("listed")[0])
}

/// What the person's own programs are listed: all of it.
fn listed(service: &mut Service<Gated>) -> Vec<(String, String, String)> {
    listed_to(service, Caller::Person)
}

/// The state work `id` is in.
fn state_of(service: &mut Service<Gated>, id: &str) -> String {
    listed(service)
        .into_iter()
        .find(|(listed, _, _)| listed == id)
        .map_or_else(|| "gone".to_owned(), |(_, state, _)| state)
}

/// Waits, taking the runs' ends in, until work `id` is in `state`: or in
/// a state it never leaves, which fails the test saying it, with the
/// work's detail.
fn until(service: &mut Service<Gated>, id: &str, state: &str) {
    let mut last = (String::new(), String::new());
    TOLD.awaited(&format!("{id} to be {state}"), PATIENCE, || {
        let _ = service.runs_ended();
        last = listed(service)
            .into_iter()
            .find(|(listed, _, _)| listed == id)
            .map_or_else(
                || ("gone".to_owned(), String::new()),
                |(_, now, detail)| (now, detail),
            );
        last.0 == state || ["finished", "failed", "cancelled", "gone"].contains(&last.0.as_str())
    });
    assert_eq!(last.0, state, "{id}: {}", last.1);
}

/// Waits, taking the runs' ends in, until no work runs.
fn idle(service: &mut Service<Gated>) {
    TOLD.awaited("no work to run", PATIENCE, || {
        let _ = service.runs_ended();
        !service.busy()
    });
}

/// Waits until `check` holds, as long as a test is waited for.
fn eventually(what: &str, check: impl Fn() -> bool) {
    TOLD.awaited(what, PATIENCE, check);
}

/// Waits until `name` has an owner on `bus` (`owned`) or has none, looked
/// at again each time the bus says its owner changed (`NameOwnerChanged`).
fn owner_until(bus: &Bus, name: &str, owned: bool) {
    let mut watcher = bus.connect();
    let rule = service::watched(name).expect("a bus name");
    watcher
        .add_match(&rule, PATIENCE)
        .expect("its owner watched");
    let deadline = Instant::now() + PATIENCE;
    while watcher.name_owner(name, PATIENCE).expect("asked").is_some() != owned {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "{name} is still {}",
            if owned { "unowned" } else { "owned" }
        );
        let _ = watcher.receive(left).expect("the bus heard");
    }
}

/// A ping whose wakes -- the ends of the runs of the service it is
/// handed to -- are heard and told as a change (`TOLD`), by a loop on a
/// thread of its own, which lives as long as the test's process: the
/// loop and its source are made there, as neither may move between
/// threads.
fn heard() -> Ping {
    let (handing, handed) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (ping, ended) = make_ping().expect("a ping");
        let mut ends: EventLoop<()> = EventLoop::new().expect("a loop");
        ends.handle()
            .insert_source(ended, |(), ()| TOLD.tell())
            .expect("the runs' ends heard");
        handing.send(ping).expect("the ping handed");
        while ends.dispatch(None, &mut ()).is_ok() {}
    });
    handed.recv_timeout(PATIENCE).expect("the ping")
}

/// What the service said, without the priorities and the messages.
fn said(service: &mut Service<Gated>) -> Vec<String> {
    service.said().into_iter().map(|said| said.text).collect()
}

const WRONG: &str = "de.ts13.atomos.Operations1.Error.WrongState";
const UNKNOWN: &str = "de.ts13.atomos.Operations1.Error.NoSuchWork";
const INVALID: &str = "org.freedesktop.DBus.Error.InvalidArgs";

/// Verifies: REQ-OPS-14. Technique: state-transition (each method in
/// each state). Oracle: specification.
#[test]
fn each_method_applies_to_work_in_the_states_it_names_and_is_refused_in_the_others() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    runner.close("copy_file");
    let first = copy(&mut service, &place);
    let second = copy(&mut service, &place);
    assert_eq!(state_of(&mut service, &first), "running");
    // One device, one copy at a time: the second waits.
    assert_eq!(state_of(&mut service, &second), "queued");
    assert!(service.busy());
    let refused = |service: &mut Service<Gated>, member: &str, id: &str| {
        ask(service, member, vec![id.into()]).expect_err("refused")
    };
    assert_eq!(refused(&mut service, "Dismiss", &first), WRONG);
    assert_eq!(resume(&mut service, &place, &first), Err(WRONG.to_owned()));
    assert_eq!(
        discard(&mut service, &place, &second),
        Err(WRONG.to_owned())
    );
    assert_eq!(refused(&mut service, "Cancel", "00000000000000ff"), UNKNOWN);
    assert_eq!(
        ask(&mut service, "Cancel", Vec::new()),
        Err(INVALID.to_owned())
    );
    assert_eq!(
        ask(&mut service, "Copy", vec!["nothing".into()]),
        Err(INVALID.to_owned())
    );
    assert_eq!(
        ask(&mut service, "Pause", vec![first.as_str().into()]),
        Err("org.freedesktop.DBus.Error.UnknownMethod".to_owned())
    );
    let other = call_from(
        ":1.7",
        atomos_namespace::name!("Other1"),
        "List",
        Vec::new(),
        0,
    );
    assert_eq!(
        replied(&service.answer(&other, Vec::new(), Ok(app()))),
        Err("org.freedesktop.DBus.Error.UnknownMethod".to_owned())
    );
    let denied = service.answer(
        &call_from(":1.7", INTERFACE, "List", Vec::new(), 0),
        Vec::new(),
        Err("another user's".to_owned()),
    );
    assert_eq!(
        replied(&denied),
        Err("org.freedesktop.DBus.Error.AccessDenied".to_owned())
    );
    assert_eq!(
        denied.messages[0].error_text(),
        Some("List is refused: another user's")
    );
    // A call that asks for no reply gets none.
    let quiet =
        call_from(":1.7", INTERFACE, "List", Vec::new(), 0).with_flags(Flags::NO_REPLY_EXPECTED);
    assert!(
        service
            .answer(&quiet, Vec::new(), Ok(app()))
            .messages
            .is_empty()
    );
    // The waiting one cancelled at once; the running one at its next step.
    ask(&mut service, "Cancel", vec![second.as_str().into()]).expect("cancelled");
    until(&mut service, &second, "cancelled");
    ask(&mut service, "Cancel", vec![first.as_str().into()]).expect("cancelled");
    runner.open("copy_file");
    until(&mut service, &first, "cancelled");
    idle(&mut service);
    assert_eq!(place.copied(), Vec::<String>::new());
    // Ended work is shown until it is dismissed, and its journal goes then.
    assert_eq!(refused(&mut service, "Cancel", &first), WRONG);
    ask(&mut service, "Dismiss", vec![first.as_str().into()]).expect("dismissed");
    ask(&mut service, "Dismiss", vec![second.as_str().into()]).expect("dismissed");
    assert_eq!(listed(&mut service), Vec::new());
    assert_eq!(place.journal_names(), Vec::<String>::new());
    // A copy run to its end: finishing while it syncs, then finished.
    runner.close("sync");
    let third = copy(&mut service, &place);
    until(&mut service, &third, "finishing");
    runner.open("sync");
    until(&mut service, &third, "finished");
    assert_eq!(place.copied(), ["album"]);
    assert_eq!(
        fs::read(place.to().join("album/inner/two")).expect("copied"),
        vec![2; 4096]
    );
}

/// Verifies: REQ-OPS-13, REQ-OPS-14. Technique: partition (descriptors
/// missing, too few, one named twice, folders that do not fit). Oracle:
/// specification (refused before anything is done).
#[test]
fn a_call_without_the_folders_it_names_is_refused_before_anything_is_done() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    let work = interface::written(&place.copy());
    // None, one short, and one handle named twice.
    assert_eq!(
        ask_as(&mut service, app(), "Copy", work.clone(), Vec::new()),
        Err(INVALID.to_owned())
    );
    assert_eq!(
        ask_as(
            &mut service,
            app(),
            "Copy",
            work.clone(),
            vec![opened(&place.to())]
        ),
        Err(INVALID.to_owned())
    );
    let mut twice = work;
    twice[6] = Value::Array(
        atomos_dbus::value::Array::new(
            atomos_dbus::signature::Type::UnixFd,
            vec![Value::UnixFd(0)],
        )
        .expect("an array"),
    );
    assert_eq!(
        ask_as(&mut service, app(), "Copy", twice, place.handed()),
        Err(INVALID.to_owned())
    );
    assert_eq!(place.journal_names(), Vec::<String>::new());
    // Work that waits, resumed with folders that do not fit it, or none.
    let id = place.journal(1, &[begun(&place, EARLIER, 1, files())]);
    assert_eq!(service.recover(Vec::new()).len(), 1);
    let mut three = place.handed();
    three.push(opened(&place.to()));
    assert_eq!(
        ask_as(
            &mut service,
            app(),
            "Resume",
            interface::resumed(&id, 2),
            three
        ),
        Err(INVALID.to_owned())
    );
    assert_eq!(
        ask_as(
            &mut service,
            app(),
            "Resume",
            interface::resumed(&id, 1),
            Vec::new()
        ),
        Err(INVALID.to_owned())
    );
    assert_eq!(
        ask_as(
            &mut service,
            app(),
            "Resume",
            vec![id.as_str().into()],
            Vec::new()
        ),
        Err(INVALID.to_owned())
    );
    assert_eq!(
        ask_as(
            &mut service,
            app(),
            "Discard",
            vec![id.as_str().into()],
            Vec::new()
        ),
        Err(INVALID.to_owned())
    );
    assert_eq!(
        ask_as(
            &mut service,
            app(),
            "Discard",
            interface::discarded(&id),
            Vec::new()
        ),
        Err(INVALID.to_owned())
    );
    assert_eq!(state_of(&mut service, &id), "interrupted");
}

/// Verifies: REQ-OPS-13. Technique: boundary value (a caller's last
/// work and the one after it; another caller's first). Oracle:
/// specification (refused as watchers beyond their bound are; a
/// dismissed work makes room).
#[test]
fn a_caller_holds_as_much_work_as_may_be_and_no_more() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    let ids: Vec<String> = (0..WORKS).map(|_| copy(&mut service, &place)).collect();
    idle(&mut service);
    let more = answer_to(
        &mut service,
        app(),
        "Copy",
        interface::written(&place.copy()),
        place.handed(),
    );
    assert_eq!(
        replied(&more),
        Err("org.freedesktop.DBus.Error.LimitsExceeded".to_owned())
    );
    assert_eq!(
        more.messages[0].error_text(),
        Some(
            format!(
                "the caller holds {WORKS} pieces of work already: ended ones are dismissed first"
            )
            .as_str()
        )
    );
    assert_eq!(place.journal_names().len(), WORKS);
    // Another caller's work is its own to count.
    copy_as(&mut service, Caller::App(PHOTOS.to_owned()), &place);
    // A work dismissed makes room.
    ask(&mut service, "Dismiss", vec![ids[0].as_str().into()]).expect("dismissed");
    copy(&mut service, &place);
    idle(&mut service);
}

/// What an app confined by Landlock opened and made, as `app` returns it.
struct Opened {
    /// The secret folder, as a path alone.
    secret: OwnedFd,
    /// The secret folder opened for reading: refused by the kernel.
    secret_read: io::ErrorKind,
    /// The folder the app may only read, opened for reading.
    shown: OwnedFd,
    /// An unnamed file made in that folder: refused by the kernel.
    shown_proof: io::ErrorKind,
    /// An unnamed file made in that folder in the access mode `3`: made,
    /// as Landlock judges a file opened so to ask neither reading nor
    /// writing.
    shown_neither: OwnedFd,
    /// An unnamed file made in the folder the app may write to.
    elsewhere_proof: OwnedFd,
}

/// What an app whose own confinement grants it everything beneath
/// `place`'s source and destination, reading alone beneath `shown`, and
/// nothing beneath `secret` opens and makes there, in a thread of the
/// test's confined as an app's process is (Landlock, decision 0139).
fn app_confined(place: &Place, shown: &Path, secret: &Path) -> Opened {
    use atomos_syscall::landlock::{
        AccessFs, AccessNet, Handled, Scope, landlock_add_path_beneath, landlock_create_ruleset,
        landlock_restrict_self,
    };
    let all = AccessFs::READ_FILE | AccessFs::READ_DIR | AccessFs::WRITE_FILE | AccessFs::MAKE_REG;
    let ruleset = landlock_create_ruleset(Handled {
        fs: all,
        net: AccessNet::empty(),
        scoped: Scope::empty(),
    })
    .expect("a ruleset");
    for (folder, access) in [
        (place.path().join("src"), all),
        (place.to(), all),
        (shown.to_owned(), AccessFs::READ_FILE | AccessFs::READ_DIR),
    ] {
        landlock_add_path_beneath(&ruleset, access, opened(&folder)).expect("granted");
    }
    let (to, shown, secret) = (place.to(), shown.to_owned(), secret.to_owned());
    std::thread::spawn(move || {
        atomos_syscall::thread::set_no_new_privs(true).expect("no_new_privs");
        landlock_restrict_self(&ruleset).expect("confined");
        let path_alone = atomos_syscall::fs::OFlags::PATH | atomos_syscall::fs::OFlags::DIRECTORY;
        let shown_read = opened(&shown);
        let shown_proof = atomos_syscall::fs::openat(
            &shown_read,
            ".",
            atomos_syscall::fs::OFlags::TMPFILE | atomos_syscall::fs::OFlags::WRONLY,
            atomos_syscall::fs::Mode::from_bits_truncate(0o600),
        );
        let shown_neither = atomos_syscall::fs::openat(
            &shown_read,
            ".",
            atomos_syscall::fs::OFlags::TMPFILE
                | atomos_syscall::fs::OFlags::WRONLY
                | atomos_syscall::fs::OFlags::RDWR,
            atomos_syscall::fs::Mode::from_bits_truncate(0o600),
        )
        .expect("made in the access mode 3, which Landlock judges as asking for neither");
        Opened {
            secret: atomos_syscall::fs::openat(
                atomos_syscall::fs::CWD,
                secret.as_path(),
                path_alone,
                atomos_syscall::fs::Mode::empty(),
            )
            .expect("a path alone, which no confinement refuses"),
            secret_read: fs::File::open(&secret).expect_err("refused").kind(),
            shown: shown_read,
            shown_proof: io::Error::from(shown_proof.expect_err("refused")).kind(),
            shown_neither,
            elsewhere_proof: common::places::proof(&opened(&to)),
        }
    })
    .join()
    .expect("the app's thread")
}

/// What came of opening an item: opened, or refused by the kernel.
fn opening(opened: Result<OwnedFd, atomos_syscall_process::Errno>) -> &'static str {
    match opened.map_err(io::Error::from) {
        Ok(_) => "opened",
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => "refused",
        Err(_) => "failed otherwise",
    }
}

/// Landlock's layers, each its rules: a folder and what may be done
/// beneath it.
type Layers = Vec<Vec<(PathBuf, atomos_syscall::landlock::AccessFs)>>;

/// An app confined by `layers` in a thread of its own, reading alone
/// handled: what the kernel shows of it, what it opens -- `folder`, and
/// its `file` and `inner/deeper` through it -- and the folder's
/// descriptor it hands over.
fn app_layered(folder: &Path, layers: Layers) -> (OwnedFd, Vec<String>) {
    use std::io::Read as _;

    use atomos_syscall::fs::{Mode, OFlags};
    use atomos_syscall::landlock::{
        AccessFs, AccessNet, Handled, Scope, landlock_add_path_beneath, landlock_create_ruleset,
        landlock_restrict_self,
    };
    let folder = folder.to_owned();
    std::thread::spawn(move || {
        // Its status opened before it is confined, read after: what the
        // kernel shows of the thread as it is then.
        let mut status = fs::File::open("/proc/thread-self/status").expect("its status");
        atomos_syscall::thread::set_no_new_privs(true).expect("no_new_privs");
        for layer in &layers {
            let ruleset = landlock_create_ruleset(Handled {
                fs: AccessFs::READ_FILE | AccessFs::READ_DIR,
                net: AccessNet::empty(),
                scoped: Scope::empty(),
            })
            .expect("a ruleset");
            for (path, access) in layer {
                landlock_add_path_beneath(&ruleset, *access, opened(path)).expect("granted");
            }
            landlock_restrict_self(&ruleset).expect("confined");
        }
        let mut lines = String::new();
        status.read_to_string(&mut lines).expect("its status");
        let shows = if lines.to_lowercase().contains("landlock") {
            "yes"
        } else {
            "no"
        };
        let mut said = vec![format!(
            "the kernel shows its domain in its status: {shows}"
        )];
        let handed = fs::File::open(&folder).map(OwnedFd::from);
        said.push(format!(
            "the app opens the folder: {}",
            if handed.is_ok() { "opened" } else { "refused" }
        ));
        let handed = handed.expect("the folder");
        for name in ["file", "inner/deeper"] {
            let opened = atomos_syscall::fs::openat(&handed, name, OFlags::RDONLY, Mode::empty());
            said.push(format!(
                "the app opens {name} beneath it: {}",
                opening(opened)
            ));
        }
        (handed, said)
    })
    .join()
    .expect("the app's thread")
}

/// Verifies: REQ-OPS-13. Technique: scenario (an app confined by Landlock
/// in a thread of the test's -- by one layer that lets it list a folder
/// alone, and by two layers, the second of which lets it read beneath one
/// folder inside alone -- hands the folder it opened to a process of the
/// same user outside its domain, as an app hands the service a source).
/// Oracle: specification (landlock(7): a rule's rights hold beneath its
/// folder, each layer's are intersected with those before, and an open is
/// judged by the domain of the thread that opens, not by the descriptor
/// it opens beneath), as a trace of each open, the app's and the
/// service's -- the question of the coordinator's ruling of 2026-12-29:
/// whether a folder's descriptor tells the service that the app may read
/// everything beneath it. It does not: the app opens the folder and is
/// refused files beneath it, which the service opens through the app's
/// descriptor; and the kernel shows no thread's domain to another.
#[test]
fn a_folder_s_descriptor_from_a_confined_app_does_not_prove_it_may_read_beneath() {
    use atomos_syscall::fs::{Mode, OFlags};
    use atomos_syscall::landlock::AccessFs;
    let place = directory();
    let folder = place.path().join("folder");
    fs::create_dir_all(folder.join("inner")).expect("made");
    fs::write(folder.join("file"), b"file").expect("written");
    fs::write(folder.join("inner/deeper"), b"deeper").expect("written");
    let read = AccessFs::READ_FILE | AccessFs::READ_DIR;
    let cases: [(&str, Layers); 2] = [
        (
            "one layer, the folder listed alone",
            vec![vec![(folder.clone(), AccessFs::READ_DIR)]],
        ),
        (
            "two layers, the second reading inner alone",
            vec![
                vec![(folder.clone(), read)],
                vec![
                    (folder.clone(), AccessFs::READ_DIR),
                    (folder.join("inner"), read),
                ],
            ],
        ),
    ];
    let mut trace = Vec::new();
    for (case, layers) in cases {
        let (handed, said) = app_layered(&folder, layers);
        trace.push(format!("{case}:"));
        trace.extend(said);
        for name in ["file", "inner/deeper"] {
            let opened = atomos_syscall::fs::openat(&handed, name, OFlags::RDONLY, Mode::empty());
            trace.push(format!(
                "the service opens {name} through the app's descriptor: {}",
                opening(opened)
            ));
        }
    }
    assert_eq!(
        trace,
        [
            "one layer, the folder listed alone:",
            "the kernel shows its domain in its status: no",
            "the app opens the folder: opened",
            "the app opens file beneath it: refused",
            "the app opens inner/deeper beneath it: refused",
            "the service opens file through the app's descriptor: opened",
            "the service opens inner/deeper through the app's descriptor: opened",
            "two layers, the second reading inner alone:",
            "the kernel shows its domain in its status: no",
            "the app opens the folder: opened",
            "the app opens file beneath it: refused",
            "the app opens inner/deeper beneath it: opened",
            "the service opens file through the app's descriptor: opened",
            "the service opens inner/deeper through the app's descriptor: opened",
        ]
    );
}

/// Verifies: REQ-OPS-13, REQ-OPS-5. Technique: scenario, partition (an
/// app whose own Landlock domain denies a folder hands it as a source and
/// as the destination: as a path alone, with a proof made in another
/// folder, with a proof that is no unnamed file or not open for writing,
/// and with one made there in the access mode `3`, which its domain lets
/// it make). Oracle: specification (decision 0335: what is handed is what
/// the app itself may do there; refused before anything is done; amended
/// 2026-12-29: a proof's access mode is read whole).
#[test]
fn a_folder_the_app_may_not_read_or_write_is_refused_however_it_is_handed() {
    let place = Place::new(HOST);
    let secret = place.path().join("secret");
    let shown = place.path().join("shown");
    for folder in [&secret, &shown] {
        fs::create_dir(folder).expect("made");
        fs::write(folder.join("file"), b"private").expect("written");
    }
    let app_opened = app_confined(&place, &shown, &secret);
    // The kernel refuses the app what its domain denies: the secret folder
    // opened for reading, an unnamed file made where it may only read.
    assert_eq!(app_opened.secret_read, io::ErrorKind::PermissionDenied);
    assert_eq!(app_opened.shown_proof, io::ErrorKind::PermissionDenied);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    let refused = |service: &mut Service<Gated>, work: Vec<Value>, handed: Vec<OwnedFd>| {
        let answer = answer_to(service, app(), "Copy", work, handed);
        assert_eq!(
            replied(&answer),
            Err("org.freedesktop.DBus.Error.AccessDenied".to_owned())
        );
        answer.messages[0]
            .error_text()
            .unwrap_or_default()
            .to_owned()
    };
    // The secret folder as a source, handed as a path alone.
    let from_secret = common::works::copy(&[secret.join("file")], place.to(), Conflict::Refuse);
    let mut handed = proven(&place.to());
    handed.push(app_opened.secret);
    let said = refused(&mut service, interface::written(&from_secret), handed);
    assert!(said.contains("handed as a path alone (O_PATH)"), "{said}");
    // The folder it may only read as the destination, proven by a file
    // made in another folder.
    let into_shown = common::works::copy(
        &[place.path().join("src/album")],
        shown.clone(),
        Conflict::Refuse,
    );
    let handed = vec![
        app_opened.shown,
        app_opened.elsewhere_proof,
        opened(&place.path().join("src")),
    ];
    let said = refused(&mut service, interface::written(&into_shown), handed);
    assert!(
        said.contains("its proof was made in another folder"),
        "{said}"
    );
    // The folder it may only read as the destination, proven by a file
    // made there in the access mode `3`: the app's domain let it make it,
    // and it proves no writing, its access mode read whole.
    let handed = vec![
        opened(&shown),
        app_opened.shown_neither,
        opened(&place.path().join("src")),
    ];
    let said = refused(&mut service, interface::written(&into_shown), handed);
    assert!(said.contains("its proof is not open for writing"), "{said}");
    // Proofs that are none: a named file open for writing, and one open
    // for reading alone.
    let named = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(place.to().join("named"))
        .expect("made");
    let read_only = fs::File::open(place.to().join("named")).expect("opened");
    for (proof, why) in [
        (OwnedFd::from(named), "its proof is no unnamed file"),
        (
            OwnedFd::from(read_only),
            "its proof is not open for writing",
        ),
    ] {
        let handed = vec![
            opened(&place.to()),
            proof,
            opened(&place.path().join("src")),
        ];
        let said = refused(&mut service, interface::written(&place.copy()), handed);
        assert!(said.contains(why), "{said}");
    }
    // A file handed as a folder.
    let handed = vec![
        opened(&place.to().join("named")),
        common::places::proof(&opened(&place.to())),
        opened(&place.path().join("src")),
    ];
    let said = refused(&mut service, interface::written(&place.copy()), handed);
    assert!(said.contains("a file handed as a folder"), "{said}");
    // Nothing begun, and nothing written in the folders.
    assert_eq!(place.journal_names(), Vec::<String>::new());
    assert_eq!(place.copied(), vec!["named".to_owned()]);
    assert_eq!(names(&shown), vec!["file".to_owned()]);
}

/// Verifies: REQ-OPS-13. Technique: partition (the app, another app, the
/// person's own programs; work of an app's and of the person's). Oracle:
/// specification (an app sees and acts on its own work alone).
#[test]
fn an_app_sees_and_acts_on_its_own_work_alone_and_the_person_on_all() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    runner.close("copy_file");
    let apps = copy(&mut service, &place);
    let persons = copy_as(&mut service, Caller::Person, &place);
    let photos = || Caller::App(PHOTOS.to_owned());
    let ids = |listed: Vec<(String, String, String)>| -> Vec<String> {
        listed.into_iter().map(|(id, _, _)| id).collect()
    };
    assert_eq!(
        ids(listed_to(&mut service, app())),
        std::slice::from_ref(&apps)
    );
    assert_eq!(ids(listed_to(&mut service, photos())), Vec::<String>::new());
    let mut all = vec![apps.clone(), persons.clone()];
    all.sort();
    assert_eq!(ids(listed(&mut service)), all);
    // Another app's work is no work it may name.
    for member in ["Cancel", "Dismiss"] {
        assert_eq!(
            ask_as(
                &mut service,
                photos(),
                member,
                vec![apps.as_str().into()],
                Vec::new()
            ),
            Err(UNKNOWN.to_owned()),
            "{member}"
        );
    }
    assert_eq!(
        ask_as(
            &mut service,
            app(),
            "Cancel",
            vec![persons.as_str().into()],
            Vec::new()
        ),
        Err(UNKNOWN.to_owned())
    );
    assert_eq!(
        ask_as(
            &mut service,
            photos(),
            "Resume",
            interface::resumed(&apps, 1),
            place.handed()
        ),
        Err(UNKNOWN.to_owned())
    );
    assert_eq!(
        ask_as(
            &mut service,
            photos(),
            "Discard",
            interface::discarded(apps.as_str()),
            proven(&place.to())
        ),
        Err(UNKNOWN.to_owned())
    );
    // The person's own programs act on all of it.
    for id in [&apps, &persons] {
        ask_as(
            &mut service,
            Caller::Person,
            "Cancel",
            vec![id.as_str().into()],
            Vec::new(),
        )
        .expect("cancelled");
    }
    runner.open("copy_file");
    until(&mut service, &apps, "cancelled");
    until(&mut service, &persons, "cancelled");
    // Recorded as whose it is.
    assert!(matches!(
        place.records(&apps).first(),
        Some(Record::Begun { owner, .. }) if *owner == files()
    ));
    assert!(matches!(
        place.records(&persons).first(),
        Some(Record::Begun {
            owner: Owner::Person,
            ..
        })
    ));
    // No app takes the person's own work up: no notification for it.
    assert!(service::notification(&persons, &Owner::Person, &place.copy()).is_none());
}

/// Verifies: REQ-OPS-14, REQ-OPS-10. Technique: state-transition. Oracle:
/// specification.
#[test]
fn the_session_s_end_stops_running_work_and_interrupts_waiting_work_which_the_person_resumes() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    runner.close("copy_file");
    let running = copy(&mut service, &place);
    let waiting = copy(&mut service, &place);
    service.stop();
    assert!(service.stopping());
    assert_eq!(
        ask_as(
            &mut service,
            app(),
            "Copy",
            interface::written(&place.copy()),
            place.handed()
        ),
        Err("de.ts13.atomos.Operations1.Error.Stopping".to_owned())
    );
    assert_eq!(state_of(&mut service, &waiting), "interrupted");
    // Nothing is resumed as the session ends.
    assert_eq!(
        resume(&mut service, &place, &waiting),
        Err(WRONG.to_owned())
    );
    runner.open("copy_file");
    idle(&mut service);
    assert_eq!(state_of(&mut service, &running), "interrupted");
    let detail = listed(&mut service)
        .into_iter()
        .map(|(_, _, detail)| detail)
        .collect::<Vec<_>>();
    assert_eq!(detail, ["session-end", "session-end"]);
    drop(service);
    // The next session asks the person for both, by a notification each,
    // though the service manager kept their folders.
    let mut service = self::service(&place, &runner, BOOT);
    let mut kept = place.kept(&running);
    kept.extend(place.kept(&waiting));
    let notices = service.recover(kept);
    assert_eq!(notices.len(), 2);
    let mut lines = said(&mut service);
    lines.sort();
    let mut ids = [running.clone(), waiting.clone()];
    ids.sort();
    assert_eq!(
        lines,
        ids.map(|id| format!("{id}: waits for the person: session-end"))
    );
    resume(&mut service, &place, &running).expect("resumed");
    until(&mut service, &running, "finished");
    assert_eq!(place.copied(), ["album"]);
    // Discarded: its staging removed, its journal too, and then gone.
    discard(&mut service, &place, &waiting).expect("discarded");
    idle(&mut service);
    assert_eq!(state_of(&mut service, &waiting), "gone");
    eventually("the journal stays", || place.journal_names().len() == 1);
    assert_eq!(place.journal_names(), [format!("{running}.journal")]);
    assert_eq!(place.copied(), ["album"]);
}

/// Holds `notice` to the notification that work `id` waits for the
/// person: GLib's call, in the app's name and words, its buttons the
/// app's actions with the work's id.
fn asks_the_person(notice: &Message, id: &str) {
    assert_eq!(
        (
            notice.path().map(ToString::to_string),
            notice.interface().map(ToString::to_string),
            notice.destination().map(ToString::to_string),
            notice.flags().contains(Flags::NO_REPLY_EXPECTED)
        ),
        (
            Some(NOTIFICATIONS_PATH.to_owned()),
            Some(NOTIFICATIONS.word().to_owned()),
            Some(NOTIFICATIONS.word().to_owned()),
            true
        )
    );
    let body = notice.body().expect("a body");
    assert_eq!(body[0].string(), Some(APP));
    let fields = body[2].array().expect("a dictionary");
    let field = |key: &str| fields.entry(key).and_then(Value::variant).expect("there");
    assert_eq!(
        field("title").string(),
        Some("Copying to Pictures was interrupted")
    );
    assert_eq!(field("default-action").string(), Some(SHOW));
    let buttons: Vec<(String, String, String)> = field("buttons")
        .array()
        .expect("buttons")
        .items()
        .iter()
        .map(|button| {
            let button = button.array().expect("a button");
            let text = |key: &str| {
                button
                    .entry(key)
                    .and_then(Value::variant)
                    .and_then(Value::string)
                    .expect("a text")
                    .to_owned()
            };
            (text("label"), text("action"), text("target"))
        })
        .collect();
    assert_eq!(
        buttons,
        [
            ("Resume".to_owned(), RESUME.to_owned(), id.to_owned()),
            ("Discard".to_owned(), DISCARD.to_owned(), id.to_owned()),
        ]
    );
}

/// The journals of each row of the owner's Q-629 table at `place`: its
/// own crash's work, kept and not kept by the service manager, work
/// resumed by itself once already, work of an earlier boot, work of the
/// person's own, and failed work.
fn table(place: &Place) -> [String; 6] {
    let own = place.journal(1, &[begun(place, BOOT, 1, files())]);
    let released = place.journal(2, &[begun(place, BOOT, 2, files())]);
    let twice = place.journal(
        3,
        &[
            begun(place, BOOT, 3, files()),
            Record::Resumed {
                automatic: true,
                boot: BOOT,
            },
        ],
    );
    let restart = place.journal(4, &[begun(place, EARLIER, 4, files())]);
    let persons = place.journal(5, &[begun(place, EARLIER, 5, Owner::Person)]);
    let failed = place.journal(
        6,
        &[
            begun(place, BOOT, 6, files()),
            Record::Ended(Outcome::Failed("the disk is full".to_owned())),
        ],
    );
    [own, released, twice, restart, persons, failed]
}

/// Verifies: REQ-OPS-15, REQ-OPS-3. Technique: decision-table (the
/// owner's Q-629 table, each row). Oracle: specification.
#[test]
fn at_its_start_the_service_goes_on_with_its_own_crash_s_work_and_asks_the_person_for_the_rest() {
    let place = Place::new(HOST);
    let [own, released, twice, restart, persons, failed] = table(&place);
    // A leftover of the failed work's staging, which its start removes.
    let leftover = place.to().join(format!(".atomos-partial-{failed}-0"));
    fs::create_dir(&leftover).expect("made");
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    let mut kept = place.kept(&own);
    kept.extend(place.kept(&failed));
    let notices = service.recover(kept);
    assert_eq!(
        said(&mut service),
        [
            format!("{own}: goes on by itself"),
            format!("{released}: waits for the person: released"),
            format!("{twice}: waits for the person: stopped-twice"),
            format!("{restart}: waits for the person: restart"),
            format!("{persons}: waits for the person: restart"),
            format!("{failed}: ended"),
        ]
    );
    // One notification for each of the app's that waits for the person,
    // in the app's name and words; none for the person's own.
    let asked_for: Vec<String> = notices
        .iter()
        .map(|notice| {
            notice.body().expect("a body")[1]
                .string()
                .expect("an id")
                .to_owned()
        })
        .collect();
    assert_eq!(
        asked_for,
        [released.clone(), twice.clone(), restart.clone()]
    );
    asks_the_person(&notices[0], &released);
    // The ended work's staging removed, it is shown as it ended.
    idle(&mut service);
    let states: Vec<(String, String, String)> = listed(&mut service)
        .into_iter()
        .filter(|(id, _, _)| id != &own)
        .collect();
    let row =
        |id: &String, state: &str, detail: &str| (id.clone(), state.to_owned(), detail.to_owned());
    assert_eq!(
        states,
        [
            row(&released, "interrupted", "released"),
            row(&twice, "interrupted", "stopped-twice"),
            row(&restart, "interrupted", "restart"),
            row(&persons, "interrupted", "restart"),
            row(&failed, "failed", "the disk is full"),
        ]
    );
    until(&mut service, &own, "finished");
    idle(&mut service);
    assert_eq!(place.copied(), ["album"]);
    assert!(!leftover.exists());
    assert_eq!(
        place.records(&own)[1],
        Record::Resumed {
            automatic: true,
            boot: BOOT
        }
    );
    drop(service);
    // Started again: what ended is shown again, and nothing goes on twice.
    let mut service = self::service(&place, &runner, BOOT);
    assert_eq!(service.recover(place.kept(&own)).len(), 3);
    let lines = said(&mut service);
    assert!(lines.contains(&format!("{own}: ended")), "{lines:?}");
    assert!(lines.contains(&format!("{failed}: ended")), "{lines:?}");
    idle(&mut service);
    assert_eq!(state_of(&mut service, &own), "finished");
    let records = place.records(&own);
    assert_eq!(records.last(), Some(&Record::Ended(Outcome::Finished)));
    assert_eq!(
        records
            .iter()
            .filter(|record| matches!(record, Record::Resumed { .. }))
            .count(),
        1
    );
}

/// Verifies: REQ-OPS-15, REQ-OPS-2. Technique: error guessing (a journal
/// of no work, a torn one, a name that is no journal's, one that cannot
/// be read). Oracle: specification.
#[test]
fn at_its_start_the_service_removes_journals_of_no_work_cuts_torn_ends_and_leaves_the_rest() {
    let place = Place::new(HOST);
    fs::create_dir_all(place.journals()).expect("made");
    fs::write(place.journals().join("0000000000000005.journal"), b"none").expect("written");
    let torn = place.journal(6, &[begun(&place, EARLIER, 6, files())]);
    let torn_path = place.journals().join(format!("{torn}.journal"));
    let whole = fs::metadata(&torn_path).expect("there").len();
    let mut tail = Record::Published.framed().expect("framed");
    tail.truncate(5);
    atomos_append::Log::open(&torn_path)
        .and_then(|mut log| log.append(&tail))
        .expect("torn");
    fs::write(place.journals().join("notes"), b"not a journal").expect("written");
    fs::create_dir(place.journals().join("0000000000000007.journal")).expect("made");
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    assert_eq!(service.recover(Vec::new()).len(), 1);
    let journal = |name: &str| place.journals().join(name).display().to_string();
    assert_eq!(
        said(&mut service),
        [
            format!(
                "{} records no work, and is removed",
                journal("0000000000000005.journal")
            ),
            format!("{torn}: waits for the person: restart"),
            format!(
                "reading {}: Is a directory (os error 21)",
                journal("0000000000000007.journal")
            ),
        ]
    );
    assert_eq!(fs::metadata(&torn_path).expect("there").len(), whole);
    assert_eq!(
        place.journal_names(),
        [
            "0000000000000006.journal",
            "0000000000000007.journal",
            "notes"
        ]
    );
}

/// Verifies: REQ-OPS-2, REQ-OPS-15. Technique: error guessing (a record
/// no crash leaves in the middle of a journal, beside a torn one).
/// Oracle: specification (§5d rule 52: a torn tail is cut, and nothing
/// else): the damaged journal is kept as it is and its work neither run
/// nor begun again -- its damaged record is the claim of a step --, while
/// the torn one heals by itself.
#[test]
fn a_journal_with_a_record_no_crash_leaves_is_kept_and_its_work_not_run() {
    let place = Place::new(HOST);
    let torn = place.journal(6, &[begun(&place, EARLIER, 6, files())]);
    let torn_path = place.journals().join(format!("{torn}.journal"));
    let whole = fs::metadata(&torn_path).expect("there").len();
    let mut tail = Record::Published.framed().expect("framed");
    tail.truncate(5);
    atomos_append::Log::open(&torn_path)
        .and_then(|mut log| log.append(&tail))
        .expect("torn");
    let first = begun(&place, EARLIER, 8, files());
    let claim = first.framed().expect("framed").len();
    let damaged = place.journal(8, &[first, Record::Claiming(1), Record::Published]);
    let damaged_path = place.journals().join(format!("{damaged}.journal"));
    let mut bytes = fs::read(&damaged_path).expect("read");
    // A bit of the claim's payload flipped, with a whole record behind it.
    bytes[claim + 8] ^= 1;
    fs::write(&damaged_path, &bytes).expect("written");
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    assert_eq!(service.recover(Vec::new()).len(), 1);
    let lines = said(&mut service);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0], format!("{torn}: waits for the person: restart"));
    assert!(
        lines[1].starts_with(&format!(
            "{} is kept as it is, and its work is not run: the journal holds a record no crash leaves",
            damaged_path.display()
        )),
        "{lines:?}"
    );
    assert_eq!(fs::metadata(&torn_path).expect("there").len(), whole);
    assert_eq!(fs::read(&damaged_path).expect("read"), bytes);
    assert_eq!(
        place.journal_names(),
        ["0000000000000006.journal", "0000000000000008.journal"]
    );
}

/// Verifies: REQ-OPS-14, REQ-OPS-15. Technique: error guessing (the
/// journals' folder a file). Oracle: specification (said whole, and the
/// call refused).
#[test]
fn journals_whose_folder_is_a_file_are_said_and_refuse_new_work() {
    let place = Place::new(HOST);
    fs::create_dir_all(place.journals().parent().expect("a parent")).expect("made");
    fs::write(place.journals(), b"a file").expect("written");
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    assert!(service.recover(Vec::new()).is_empty());
    let shown = place.journals().display().to_string();
    assert_eq!(
        said(&mut service),
        [format!(
            "reading the journals {shown}: Not a directory (os error 20)"
        )]
    );
    let refused = answer_to(
        &mut service,
        app(),
        "Copy",
        interface::written(&place.copy()),
        place.handed(),
    );
    assert_eq!(
        replied(&refused),
        Err("org.freedesktop.DBus.Error.Failed".to_owned())
    );
    assert!(
        refused.messages[0]
            .error_text()
            .is_some_and(|text| text.starts_with(&format!("beginning {shown}/"))),
        "{:?}",
        refused.messages[0].error_text()
    );
}

/// Verifies: REQ-OPS-14, REQ-OPS-15. Technique: error guessing (a folder
/// of journals the service may read but not write). Oracle:
/// specification (what it would remove or cut said, and what it cannot
/// record refused).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn journals_that_cannot_be_written_are_said_and_refuse_what_needs_them() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let ended = place.journal(
        1,
        &[
            begun(&place, BOOT, 1, files()),
            Record::Ended(Outcome::Cancelled),
        ],
    );
    let torn = place.journal(2, &[begun(&place, EARLIER, 2, files())]);
    let torn_path = place.journals().join(format!("{torn}.journal"));
    atomos_append::Log::open(&torn_path)
        .and_then(|mut log| log.append(b"torn"))
        .expect("torn");
    fs::set_permissions(&torn_path, fs::Permissions::from_mode(0o400)).expect("read-only");
    fs::write(place.journals().join("0000000000000003.journal"), b"none").expect("written");
    fs::set_permissions(place.journals(), fs::Permissions::from_mode(0o500)).expect("read-only");
    let mut service = self::service(&place, &runner, BOOT);
    let _ = service.recover(Vec::new());
    idle(&mut service);
    let lines = said(&mut service);
    let journal = |name: &str| place.journals().join(name).display().to_string();
    for line in [
        format!(
            "removing {}: Permission denied (os error 13)",
            journal("0000000000000003.journal")
        ),
        format!(
            "cutting the torn end of {}: Permission denied (os error 13)",
            torn_path.display()
        ),
    ] {
        assert!(lines.contains(&line), "{line} not in {lines:?}");
    }
    let refused = answer_to(
        &mut service,
        app(),
        "Copy",
        interface::written(&place.copy()),
        place.handed(),
    );
    assert!(
        refused.messages[0]
            .error_text()
            .is_some_and(|text| text.starts_with("beginning ")),
        "{:?}",
        refused.messages[0].error_text()
    );
    // Dismissed, the ended work's journal cannot go: said, and gone from
    // the list all the same.
    ask(&mut service, "Dismiss", vec![ended.as_str().into()]).expect("dismissed");
    assert_eq!(
        said(&mut service),
        [format!(
            "removing {}: Permission denied (os error 13)",
            journal(&format!("{ended}.journal"))
        )]
    );
    // Discarded, the waiting work's end cannot be recorded: refused, and
    // the work stays as it was, nothing of it run.
    let refused = answer_to(
        &mut service,
        app(),
        "Discard",
        interface::discarded(torn.as_str()),
        proven(&place.to()),
    );
    assert!(
        refused.messages[0]
            .error_text()
            .is_some_and(|text| text.starts_with(&format!("recording in {}", torn_path.display()))),
        "{:?}",
        refused.messages[0].error_text()
    );
    assert_eq!(state_of(&mut service, &torn), "interrupted");
    idle(&mut service);
    assert_eq!(place.copied(), Vec::<String>::new());
    fs::set_permissions(place.journals(), fs::Permissions::from_mode(0o700)).expect("writable");
}

/// Verifies: REQ-OPS-14. Technique: error guessing. Oracle: specification
/// (the run fails, saying why).
#[test]
fn work_whose_journal_is_gone_when_it_is_resumed_fails_saying_so() {
    let place = Place::new(HOST);
    let id = place.journal(1, &[begun(&place, EARLIER, 1, files())]);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    assert_eq!(service.recover(Vec::new()).len(), 1);
    let journal = place.journals().join(format!("{id}.journal"));
    fs::remove_file(&journal).expect("removed");
    resume(&mut service, &place, &id).expect("resumed");
    until(&mut service, &id, "failed");
    let listed = listed(&mut service);
    assert!(
        listed[0]
            .2
            .starts_with(&format!("opening its journal {}: ", journal.display())),
        "{listed:?}"
    );
    assert_eq!(place.copied(), Vec::<String>::new());
    let lines = said(&mut service);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with(&format!("recording in {}", journal.display()))),
        "{lines:?}"
    );
}

/// Verifies: REQ-OPS-16. Technique: error guessing (the helper ends
/// without saying how: a crash, the kernel's end of it). Oracle:
/// specification (the failure recorded, what was staged removed).
#[test]
fn a_run_that_breaks_is_recorded_as_failed_and_what_it_staged_is_removed() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    runner.close("start");
    let id = copy(&mut service, &place);
    let staged = place.to().join(format!(".atomos-partial-{id}-0"));
    fs::create_dir(&staged).expect("staged");
    let why = "the copy's helper ended unasked: killed by SIGSYS";
    runner.break_next(why);
    // The removal of its staging broken in turn: said, and the work stays
    // failed, for a later run to remove it.
    runner.break_next("the cleaning broke");
    runner.open("start");
    until(&mut service, &id, "failed");
    idle(&mut service);
    assert_eq!(
        listed(&mut service),
        [(
            id.clone(),
            "failed".to_owned(),
            format!(
                "{why}; what it wrote may be left under hidden names in {}: the cleaning broke",
                place.to().display()
            )
        )]
    );
    assert_eq!(
        place.records(&id).last(),
        Some(&Record::Ended(Outcome::Failed(why.to_owned())))
    );
    assert!(staged.exists());
    assert_eq!(
        said(&mut service),
        [format!("{id}: {why}"), format!("{id}: the cleaning broke")]
    );
    // Not dismissed while it may have left something; discarded, what it
    // staged is removed, its journal too, and it is gone.
    let refused = ask(&mut service, "Dismiss", vec![id.as_str().into()]);
    assert_eq!(
        refused,
        Err("de.ts13.atomos.Operations1.Error.WrongState".to_owned())
    );
    discard(&mut service, &place, &id).expect("discarded");
    idle(&mut service);
    assert_eq!(state_of(&mut service, &id), "gone");
    eventually("the journal stays", || place.journal_names().is_empty());
    assert!(!staged.exists());
}

/// Verifies: REQ-OPS-14. Technique: boundary (as many watchers of one
/// caller as may be, and one more, while others watch). Oracle:
/// specification -- one caller takes no more than its share of the
/// places, and another is still told.
#[test]
fn one_caller_watches_as_often_as_it_may_and_another_still_watches() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    let watch = |service: &mut Service<Gated>, name: &str, caller: Caller| {
        service.answer(
            &call_from(name, INTERFACE, "Watch", Vec::new(), 0),
            Vec::new(),
            Ok(caller),
        )
    };
    let photos = || Caller::App(PHOTOS.to_owned());
    for index in 0..WATCHERS_OF_A_CALLER {
        let name = format!(":1.{}", 100 + index);
        assert_eq!(watch(&mut service, &name, photos()).watching, Some(name));
    }
    let refused = watch(&mut service, ":1.90", photos());
    assert_eq!(
        (replied(&refused), refused.watching),
        (
            Err("org.freedesktop.DBus.Error.LimitsExceeded".to_owned()),
            None
        )
    );
    assert_eq!(
        refused.messages[0].error_text(),
        Some(format!("{WATCHERS_OF_A_CALLER} connections of the caller's watch already").as_str())
    );
    // Another app, and the person's own programs, still watch.
    let other = watch(&mut service, ":1.91", app());
    assert_eq!(other.watching.as_deref(), Some(":1.91"));
    let person = watch(&mut service, ":1.92", Caller::Person);
    assert_eq!(person.watching.as_deref(), Some(":1.92"));
    // One of the app's goes: it may watch once more.
    assert_eq!(service.gone(":1.100"), service::watched(":1.100"));
    let again = watch(&mut service, ":1.90", photos());
    assert_eq!(again.watching.as_deref(), Some(":1.90"));
}

/// Verifies: REQ-OPS-14. Technique: boundary (as many watchers as may
/// be, and one more). Oracle: specification.
#[test]
fn watchers_are_told_the_work_they_see_and_as_many_as_may_watch() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    let watch = |service: &mut Service<Gated>, name: &str, caller: Caller| {
        service.answer(
            &call_from(name, INTERFACE, "Watch", Vec::new(), 0),
            Vec::new(),
            Ok(caller),
        )
    };
    // The person's own programs and the app, each as often as one caller
    // may watch, and as many as may watch but one.
    for index in 0..WATCHERS - 1 {
        let name = format!(":1.{}", 100 + index);
        let caller = if index % 2 == 0 {
            Caller::Person
        } else {
            app()
        };
        let answer = watch(&mut service, &name, caller);
        assert_eq!(answer.watching, Some(name));
    }
    let other = watch(&mut service, ":1.98", Caller::App(PHOTOS.to_owned()));
    assert_eq!(other.watching.as_deref(), Some(":1.98"));
    let again = watch(&mut service, ":1.100", Caller::Person);
    assert_eq!((replied(&again).map(drop), again.watching), (Ok(()), None));
    let more = watch(&mut service, ":1.99", Caller::Person);
    assert_eq!(
        replied(&more),
        Err("org.freedesktop.DBus.Error.LimitsExceeded".to_owned())
    );
    // One goes: the bus's rule for it is dropped, and another may watch.
    assert_eq!(service.gone(":1.100"), service::watched(":1.100"));
    assert_eq!(service.gone(":1.100"), None);
    let one = watch(&mut service, ":1.99", Caller::Person);
    assert_eq!(one.watching.as_deref(), Some(":1.99"));
    // The app's copy told to each watcher that sees it, by its own signal
    // -- not to another app's --, and told again only where it changed.
    // Held before it begins, so that nothing of it changes until the test
    // lets it: a run that walks counts what it copies, a change it tells.
    runner.close("start");
    let copied = answer_to(
        &mut service,
        app(),
        "Copy",
        interface::written(&place.copy()),
        place.handed(),
    );
    let id = replied(&copied).expect("started")[0]
        .string()
        .expect("an id")
        .to_owned();
    let told = &copied.messages[1..];
    assert_eq!(told.len(), WATCHERS - 1);
    assert!(told.iter().all(|signal| {
        signal.member().map(ToString::to_string).as_deref() == Some(CHANGED)
            && signal
                .destination()
                .is_some_and(|name| name.as_ref() != ":1.98")
    }));
    assert!(service.told().is_empty());
    ask(&mut service, "Cancel", vec![id.as_str().into()]).expect("cancelled");
    runner.open("start");
    until(&mut service, &id, "cancelled");
    let dismissed = answer_to(
        &mut service,
        app(),
        "Dismiss",
        vec![id.as_str().into()],
        Vec::new(),
    );
    let removed: Vec<&Message> = dismissed
        .messages
        .iter()
        .filter(|signal| signal.member().map(ToString::to_string).as_deref() == Some(REMOVED))
        .collect();
    assert_eq!(removed.len(), WATCHERS - 1);
    assert!(
        removed
            .iter()
            .all(|signal| signal.body().expect("a body")[0].string() == Some(id.as_str()))
    );
}

/// Verifies: REQ-OPS-14. Technique: partition (the bus's signal, others
/// alike). Oracle: specification.
#[test]
fn a_connection_is_gone_only_where_the_bus_says_its_name_lost_its_owner() {
    let owner_changed = |sender: &str, member: &str, new: &str| {
        Message::signal(BUS_PATH, BUS, member)
            .and_then(|signal| signal.with_sender(sender))
            .and_then(|signal| signal.with_body(vec![":1.5".into(), ":1.5".into(), new.into()]))
            .expect("a signal")
    };
    assert_eq!(
        service::left(&owner_changed(BUS.word(), "NameOwnerChanged", "")),
        Some(":1.5".to_owned())
    );
    assert_eq!(
        service::left(&owner_changed(BUS.word(), "NameOwnerChanged", ":1.5")),
        None
    );
    assert_eq!(
        service::left(&owner_changed(":1.9", "NameOwnerChanged", "")),
        None
    );
    assert_eq!(
        service::left(&owner_changed(BUS.word(), "NameAcquired", "")),
        None
    );
    let call = call_from(":1.7", INTERFACE, "List", Vec::new(), 0);
    assert_eq!(service::left(&call), None);
    let strange = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
        .and_then(|signal| signal.with_sender(BUS.word()))
        .expect("a signal");
    assert_eq!(service::left(&strange), None);
}

/// What the service manager's socket `socket` was told next, within the
/// test's patience: its text, and how many descriptors came with it.
fn told_the_manager(socket: &UnixDatagram) -> (String, usize) {
    let mut buffer = [0; 256];
    let received = Uninterrupted::new(socket, PATIENCE)
        .received(|socket| {
            atomos_syscall::net::recvmsg(socket.as_fd(), &mut buffer, RecvFlags::empty())
                .map_err(std::io::Error::from)
        })
        .expect("told");
    (
        String::from_utf8(buffer[..received.length].to_vec()).expect("text"),
        received.descriptors.len(),
    )
}

/// Verifies: REQ-OPS-3. Technique: scenario (the service manager's store
/// of descriptors, at a path and at an abstract name). Oracle:
/// specification (`sd_pid_notify_with_fds(3)`'s words).
#[test]
fn each_work_s_folders_are_kept_by_the_service_manager_until_the_work_is_gone() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    // The manager's socket in a shallow folder: a path beneath the
    // coverage build's target is longer than an address holds (§5d rule 31).
    let shallow = atomos_testkit::shallow::directory("notify").expect("a shallow directory");
    let path = shallow.path().join("notify");
    let manager = UnixDatagram::bind(&path).expect("bound");
    let store = Store::at(Some(path.display().to_string()));
    let mut service = service_with(&place, &runner, store, BOOT);
    // Folders kept for work that is gone, and under names that are no
    // work's, are let go at the start, each by its name.
    let mut kept = vec![("stranger".to_owned(), opened(&place.to()))];
    kept.extend(place.kept("00000000000000aa"));
    assert!(service.recover(kept).is_empty());
    for name in ["stranger", "00000000000000aa.0", "00000000000000aa.1"] {
        assert_eq!(
            told_the_manager(&manager),
            (format!("FDSTOREREMOVE=1\nFDNAME={name}"), 0)
        );
    }
    // Each folder kept under its own name, the destination's first.
    let id = copy(&mut service, &place);
    for place in 0..2 {
        assert_eq!(
            told_the_manager(&manager),
            (format!("FDSTORE=1\nFDNAME={id}.{place}"), 1)
        );
    }
    until(&mut service, &id, "finished");
    ask(&mut service, "Dismiss", vec![id.as_str().into()]).expect("dismissed");
    for place in 0..2 {
        assert_eq!(
            told_the_manager(&manager),
            (format!("FDSTOREREMOVE=1\nFDNAME={id}.{place}"), 0)
        );
    }
    drop(service);
    // Resumed with its folders handed again: what was kept of it let go
    // first, so that the store holds one set of them.
    let waiting = place.journal(7, &[begun(&place, EARLIER, 7, files())]);
    let store = Store::at(Some(path.display().to_string()));
    let mut service = service_with(&place, &runner, store, BOOT);
    assert_eq!(service.recover(Vec::new()).len(), 1);
    resume(&mut service, &place, &waiting).expect("resumed");
    for place in 0..2 {
        assert_eq!(
            told_the_manager(&manager),
            (format!("FDSTOREREMOVE=1\nFDNAME={waiting}.{place}"), 0)
        );
    }
    for place in 0..2 {
        assert_eq!(
            told_the_manager(&manager),
            (format!("FDSTORE=1\nFDNAME={waiting}.{place}"), 1)
        );
    }
    until(&mut service, &waiting, "failed");
    drop(service);
    // At an abstract name, as systemd's may be.
    let name = format!("atomos-operations-test-{}", std::process::id());
    let address =
        atomos_syscall::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("a name");
    let abstract_manager = UnixDatagram::unbound().expect("a socket");
    atomos_syscall::net::bind(abstract_manager.as_fd(), &address).expect("bound");
    fs::remove_dir_all(place.to().join("album")).expect("emptied");
    let store = Store::at(Some(format!("@{name}")));
    let mut service = service_with(&place, &runner, store, BOOT);
    let id = copy(&mut service, &place);
    for place in 0..2 {
        assert_eq!(
            told_the_manager(&abstract_manager),
            (format!("FDSTORE=1\nFDNAME={id}.{place}"), 1)
        );
    }
    until(&mut service, &id, "finished");
    // No socket, or an empty one: nothing kept, and nothing said.
    assert_eq!(Store::at(Some(String::new())), Store::default());
    let _ = said(&mut service);
    drop(service);
    // Work the crash cut off whose folders were kept in part: what was
    // kept let go, and the work waits for the person.
    let cut = place.journal(8, &[begun(&place, BOOT, 8, files())]);
    let store = Store::at(Some(path.display().to_string()));
    let mut service = service_with(&place, &runner, store, BOOT);
    let mut kept = place.kept(&cut);
    kept.remove(0);
    assert_eq!(service.recover(kept).len(), 1);
    assert_eq!(
        told_the_manager(&manager),
        (format!("FDSTOREREMOVE=1\nFDNAME={cut}.0"), 0)
    );
    let lines = said(&mut service);
    assert!(
        lines.contains(&format!("{cut}: waits for the person: released")),
        "{lines:?}"
    );
}

/// Verifies: REQ-OPS-3. Technique: error guessing (a service manager that
/// is not there). Oracle: specification (said, and the work runs on).
#[test]
fn a_service_manager_that_keeps_nothing_is_said_and_the_work_runs_on() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let store = Store::at(Some(place.path().join("gone").display().to_string()));
    let mut service = service_with(&place, &runner, store, BOOT);
    let id = copy(&mut service, &place);
    until(&mut service, &id, "finished");
    ask(&mut service, "Dismiss", vec![id.as_str().into()]).expect("dismissed");
    let lines = said(&mut service);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!(
            "{id}: the service manager keeps none of its folders: "
        )),
        "{lines:?}"
    );
    assert!(
        lines[1].starts_with(&format!(
            "{id}: the service manager was not told to let its folders go: "
        )),
        "{lines:?}"
    );
    assert_eq!(place.copied(), ["album"]);
}

/// The service served on `connection` to `bus` in a thread of its own,
/// at `place`, as user `uid`: once its name has an owner. Its thread ends
/// with the bus, with what it said.
fn served(
    bus: &Bus,
    mut connection: Connection,
    place: &Place,
    uid: u32,
    runner: &Arc<Gated>,
) -> JoinHandle<String> {
    let places = Places {
        journals: place.journals(),
        processes: place.processes(),
    };
    let runner = Arc::clone(runner);
    let thread = std::thread::spawn(move || {
        let signals = Signals::new(&[]).expect("a source of no signals");
        let (ping, ended) = make_ping().expect("a ping");
        let mut service = Service::new(Setting {
            runner,
            places,
            store: Store::default(),
            boot: BOOT,
            uid,
            barrier: Some(Duration::from_millis(20)),
            ping,
            serves: serves_photos,
        });
        let mut out: Vec<u8> = Vec::new();
        let served = serving::serve(
            &mut service,
            &mut connection,
            (signals, ended),
            Vec::new(),
            &mut out,
        );
        let mut said = String::from_utf8(out).expect("text");
        if let Err(error) = served {
            said = format!("{said}<3>ended: {}\n", atomos_error::said(&error));
        }
        said
    });
    owner_until(bus, NAME.word(), true);
    thread
}

/// `member` of the service's interface called on `bus` with `body` and
/// `descriptors`.
fn call(
    bus: &mut Connection,
    member: &str,
    body: Vec<Value>,
    descriptors: Vec<OwnedFd>,
) -> Result<Vec<Value>, connection::Error> {
    let call = Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(INTERFACE))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .map(|call| call.with_fds(descriptors))
        .expect("a call");
    bus.call(&call, PATIENCE)
        .map(|reply| reply.body().expect("a body").to_vec())
}

/// The service's bus stopped under it: what it said.
fn ended(mut bus: Bus, thread: JoinHandle<String>) -> String {
    bus.stop();
    thread.join().expect("the service's thread")
}

/// systemd's name on the bus, which the person's service manager takes.
const SYSTEMD: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1");

/// Where the image installs a person's own manager's units.
const USER_UNITS: &str = "/usr/lib/systemd/user";

/// A unit the person's service manager has loaded, as a test's manager
/// says it: its name, the group it runs it in and the file it was loaded
/// from.
struct Loaded {
    /// Its name.
    unit: String,
    /// Its group, from the hierarchy's root (`ControlGroup`).
    group: String,
    /// Its file (`FragmentPath`).
    fragment: String,
}

impl Loaded {
    /// The unit `unit` of the person's apps' slice, as the image installs
    /// it, run where its name says.
    fn installed(unit: &str) -> Self {
        let uid = uid();
        Self {
            unit: unit.to_owned(),
            group: format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}"),
            fragment: format!("{USER_UNITS}/{unit}"),
        }
    }
}

/// The person's service manager on `bus`, as systemd's user instance
/// answers the questions that prove a caller's unit: `GetUnit`, the unit's
/// `ControlGroup` and its `Unit` interface whole; `loaded` its one unit,
/// where it has one, and every other name not loaded.
fn manager(bus: &Bus, loaded: Option<Loaded>) -> StandIn {
    StandIn::start(bus, &[SYSTEMD], move |call| {
        vec![answered(call, loaded.as_ref()).expect("an answer")]
    })
}

/// The manager's answer to `call`, `loaded` its one unit.
fn answered(
    call: &Message,
    loaded: Option<&Loaded>,
) -> Result<Message, atomos_dbus::message::Error> {
    let member = call.member().map_or_else(String::new, ToString::to_string);
    let body = call.body().expect("a body").to_vec();
    let path = call.path().map_or_else(String::new, ToString::to_string);
    let ours = |unit: &Loaded| path == UnitPath::of(&unit.unit).as_ref();
    match (member.as_str(), loaded) {
        ("GetUnit", Some(unit)) if body[0].string() == Some(unit.unit.as_str()) => {
            let object = atomos_dbus::names::ObjectPath::read(UnitPath::of(&unit.unit).as_ref())
                .expect("a path");
            Message::method_return(call)
                .and_then(|answer| answer.with_body(vec![Value::ObjectPath(object)]))
        }
        ("Get", Some(unit)) if ours(unit) && body[1].string() == Some("ControlGroup") => {
            Message::method_return(call).and_then(|answer| {
                answer.with_body(vec![Value::Variant(Box::new(unit.group.as_str().into()))])
            })
        }
        ("GetAll", Some(unit)) if ours(unit) => {
            let text = |value: &str| Value::Variant(Box::new(value.into()));
            let properties = Array::dictionary(
                Type::String,
                Type::Variant,
                vec![
                    ("Id".into(), text(&unit.unit)),
                    ("LoadState".into(), text("loaded")),
                    ("ActiveState".into(), text("active")),
                    ("SubState".into(), text("running")),
                    ("Transient".into(), Value::Variant(Box::new(false.into()))),
                    ("FragmentPath".into(), text(&unit.fragment)),
                    (
                        "DropInPaths".into(),
                        Value::Variant(Box::new(Value::Array(
                            Array::new(Type::String, Vec::new()).expect("as"),
                        ))),
                    ),
                ],
            )
            .expect("a{sv}");
            Message::method_return(call)
                .and_then(|answer| answer.with_body(vec![Value::Array(properties)]))
        }
        _ => Message::error(
            call,
            const {
                ReverseDomainName::standard(
                    Standard::FreeDesktop,
                    "org.freedesktop.systemd1.NoSuchUnit",
                )
            },
            "not loaded",
        ),
    }
}

/// Verifies: REQ-OPS-13. Technique: partition (a terminal's shell, a
/// login's session, an app the service serves, an app it does not, a
/// unit in the apps' slice that is no app's, a unit of the person's manager that is neither, a process
/// outside the person's manager and sessions, another user, a caller
/// whose process cannot be read) and breaker (an app's unit by its name
/// that the person's manager loaded from the person's own files, runs
/// elsewhere, or has not loaded; the person's-user bound asked of the
/// person's own user in place of the caller's, which lets another user's
/// caller on to be judged by its place). Oracle: specification (fail
/// closed; decision 0274: a grant only from an installed app's own unit;
/// coretech-r46 B1: admission the one judge of another user).
#[test]
fn the_service_answers_the_person_s_apps_and_own_programs_and_no_other() {
    let uid = uid();
    let session = format!("/user.slice/user-{uid}.slice/session-3.scope");
    let elsewhere = "which is neither a session, a terminal's shell nor an app";
    let files = "app-de.ts13.atomos.Files.service";
    let photos = "app-de.ts13.atomos.Photos.service";
    let unproven = "claims an app's unit the service manager does not prove";
    let home = Loaded {
        fragment: format!("/home/person/.config/systemd/user/{photos}"),
        ..Loaded::installed(photos)
    };
    let moved = Loaded {
        group: format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{photos}/sub"),
        ..Loaded::installed(photos)
    };
    let cases = [
        (HOST, 0, None, None),
        (session.as_str(), 0, None, None),
        (
            "app.slice/app-de.ts13.atomos.Files.service",
            0,
            Some(Loaded::installed(files)),
            Some(format!(
                "is the app {APP}, which the service does not serve: it serves an app whose \
                 program needs it"
            )),
        ),
        (
            "app.slice/app-de.ts13.atomos.Photos.service",
            0,
            Some(Loaded::installed(photos)),
            None,
        ),
        (
            "app.slice/app-de.ts13.atomos.Photos.service",
            0,
            Some(home),
            Some(unproven.to_owned()),
        ),
        (
            "app.slice/app-de.ts13.atomos.Photos.service",
            0,
            Some(moved),
            Some(unproven.to_owned()),
        ),
        (
            "app.slice/app-de.ts13.atomos.Photos.service",
            0,
            None,
            Some(unproven.to_owned()),
        ),
        (
            "app.slice/atomos-other.service",
            0,
            None,
            Some("runs as no app".to_owned()),
        ),
        (
            "session.slice/atomos-test.service",
            0,
            None,
            Some(format!(
                "runs in session.slice/atomos-test.service, {elsewhere}"
            )),
        ),
        (
            "/system.slice/atomos-test.service",
            0,
            None,
            Some(format!(
                "runs in /system.slice/atomos-test.service, {elsewhere}"
            )),
        ),
        (
            HOST,
            1,
            None,
            Some("runs as another user, not as the person the service serves".to_owned()),
        ),
        ("", 0, None, Some("could not be read".to_owned())),
    ];
    for (group, other, loaded, refusal) in cases {
        judged(group, uid + other, loaded, refusal.as_deref());
    }
}

/// A caller in `group` asks the service run as `uid`, the person's
/// manager having loaded `loaded`: refused as `refusal` says, or answered
/// where it says nothing; the refusal said once, before the service's end.
fn judged(group: &str, uid: u32, loaded: Option<Loaded>, refusal: Option<&str>) {
    let place = Place::new(HOST);
    if group.is_empty() {
        fs::remove_dir_all(place.processes()).expect("removed");
    } else {
        place.running_in(group);
    }
    let bus = Bus::start("operations");
    let mut systemd = manager(&bus, loaded);
    let runner = Arc::new(Gated::default());
    let thread = served(&bus, bus.connect(), &place, uid, &runner);
    let mut caller = bus.connect();
    match (call(&mut caller, "List", Vec::new(), Vec::new()), refusal) {
        (Ok(body), None) => assert_eq!(read_list(&body[0]), Vec::new(), "{group}"),
        (Err(connection::Error::Refused { name, text }), Some(refusal)) => {
            assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied", "{group}");
            assert!(text.contains(refusal), "{group}: {text}");
        }
        (answer, refusal) => panic!("{group}: {answer:?}, not {refusal:?}"),
    }
    systemd.stop();
    let said = ended(bus, thread);
    let mut lines = said.lines();
    if let Some(refusal) = refusal {
        let first = lines.next().unwrap_or_default();
        assert!(
            first.starts_with("<4>[operations-caller-refused] a caller is refused: ")
                && first.contains(refusal),
            "{said}"
        );
    }
    assert!(
        lines.next().is_some_and(|line| line.starts_with("<3>")),
        "{said}"
    );
}

/// Verifies: REQ-OPS-13. Technique: scenario (a connection refused three
/// times, another between, and as many others as the service remembers
/// after them). Oracle: specification (said once a connection, the
/// memory of it bounded).
#[test]
fn a_refused_caller_is_said_once_a_connection() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    let refuse = |service: &mut Service<Gated>, sender: &str| {
        let answer = service.answer(
            &call_from(sender, INTERFACE, "List", Vec::new(), 0),
            Vec::new(),
            Err(format!("{sender} runs as no app")),
        );
        assert_eq!(
            replied(&answer),
            Err("org.freedesktop.DBus.Error.AccessDenied".to_owned())
        );
    };
    for sender in [":1.7", ":1.7", ":1.8", ":1.7"] {
        refuse(&mut service, sender);
    }
    let entries = service.said();
    assert!(
        entries
            .iter()
            .all(|entry| entry.message.name == "operations-caller-refused"),
        "{entries:?}"
    );
    assert_eq!(
        entries
            .into_iter()
            .map(|entry| entry.text)
            .collect::<Vec<_>>(),
        [
            "a caller is refused: :1.7 runs as no app",
            "a caller is refused: :1.8 runs as no app"
        ]
    );
    for other in 0..service::REFUSALS_SAID {
        refuse(&mut service, &format!(":2.{other}"));
    }
    assert_eq!(said(&mut service).len(), service::REFUSALS_SAID);
    refuse(&mut service, ":1.7");
    assert_eq!(
        said(&mut service),
        ["a caller is refused: :1.7 runs as no app"]
    );
}

/// Verifies: REQ-OPS-13. Technique: inspection (atomos's table of its
/// programs). Oracle: specification (the coordinator's ruling of
/// 2026-12-30: no app confined by a view of the files is served before
/// that view is laid on the work's helper).
#[test]
fn no_app_asks_the_service_before_an_app_s_view_can_be_laid_on_its_helper() {
    let asking: Vec<&str> = atomos_programs::PROGRAMS
        .iter()
        .filter_map(|program| program.identifier)
        .map(ReverseDomainName::word)
        .filter(|app| service::asks_the_service(app))
        .collect();
    assert_eq!(
        asking,
        Vec::<&str>::new(),
        "an app's program needs the service: hold here that its profile confines it by no view \
         of the files (atomos-app-profile's confinement section empty), which roadmap M22.3, \
         its part 3, lays on the work's helper before an app it confines is served"
    );
}

/// Verifies: REQ-OPS-13. Technique: error guessing (a caller gone before
/// it is judged). Oracle: specification (nothing done).
#[test]
fn a_call_whose_caller_is_gone_before_it_is_judged_does_nothing() {
    let place = Place::new(HOST);
    let bus = Bus::start("operations");
    let connection = bus.connect();
    let unique = connection.unique_name().to_string();
    // A copy sent to the service before it serves, by a caller that is
    // gone by then.
    let mut gone = bus.connect();
    let gone_name = gone.unique_name().to_string();
    let copy = Message::method_call(PATH, "Copy")
        .and_then(|call| call.with_interface(INTERFACE))
        .and_then(|call| call.with_destination(&unique))
        .and_then(|call| call.with_body(interface::written(&place.copy())))
        .map(|call| call.with_fds(place.handed()))
        .map(|call| call.with_flags(Flags::NO_REPLY_EXPECTED))
        .expect("a call");
    gone.send(&copy, PATIENCE).expect("sent");
    drop(gone);
    owner_until(&bus, &gone_name, false);
    let runner = Arc::new(Gated::default());
    let thread = served(&bus, connection, &place, uid(), &runner);
    let mut caller = bus.connect();
    let body = call(&mut caller, "List", Vec::new(), Vec::new()).expect("listed");
    assert_eq!(read_list(&body[0]), Vec::new());
    assert_eq!(place.copied(), Vec::<String>::new());
    assert_eq!(place.journal_names(), Vec::<String>::new());
    // The gone caller's refusal said once, before the service's end.
    let said = ended(bus, thread);
    let mut lines = said.lines();
    assert!(
        lines.next().is_some_and(|line| {
            line.starts_with("<4>[operations-caller-refused] a caller is refused: ")
                && line.contains(&gone_name)
        }),
        "{said}"
    );
    assert!(lines.any(|line| line.starts_with("<3>ended: ")), "{said}");
}

/// The signals of the service that came to `bus` within `patience`, until
/// `last` says it has them all.
fn signals_until(bus: &mut Connection, last: impl Fn(&Message) -> bool) -> Vec<Message> {
    let mut signals = Vec::new();
    let started = Instant::now();
    loop {
        let left = PATIENCE.saturating_sub(started.elapsed());
        let message = bus
            .receive(left)
            .expect("received")
            .expect("a signal in time");
        if message.kind() == MessageKind::Signal
            && message.interface().map(ToString::to_string).as_deref() == Some(INTERFACE.word())
        {
            let done = last(&message);
            signals.push(message);
            if done {
                return signals;
            }
        }
    }
}

/// Verifies: REQ-OPS-16, REQ-OPS-14. Technique: scenario (the app's
/// connection ends while its copy runs, as it does when the app
/// crashes). Oracle: specification.
#[test]
fn work_goes_on_and_is_told_to_those_watching_when_the_app_that_asked_for_it_is_gone() {
    let place = Place::new(HOST);
    let bus = Bus::start("operations");
    let runner = Arc::new(Gated::default());
    runner.close("copy_file");
    let thread = served(&bus, bus.connect(), &place, uid(), &runner);
    let mut app = bus.connect();
    let id = call(
        &mut app,
        "Copy",
        interface::written(&place.copy()),
        place.handed(),
    )
    .expect("started")[0]
        .string()
        .expect("an id")
        .to_owned();
    let mut watcher = bus.connect();
    let first = call(&mut watcher, "Watch", Vec::new(), Vec::new()).expect("watching");
    assert_eq!(
        read_list(&first[0]),
        [(id.clone(), "running".to_owned(), String::new())]
    );
    // The app is gone; its copy goes on.
    drop(app);
    runner.open("copy_file");
    let state = |signal: &Message| {
        signal.body().ok().and_then(|body| {
            let fields = body.first()?.fields()?;
            Some(fields[3].string()?.to_owned())
        })
    };
    let told = signals_until(&mut watcher, |signal| {
        state(signal).as_deref() == Some("finished")
    });
    assert!(
        told.iter()
            .all(|signal| signal.member().map(ToString::to_string).as_deref() == Some(CHANGED))
    );
    assert_eq!(place.copied(), ["album"]);
    call(
        &mut watcher,
        "Dismiss",
        vec![id.as_str().into()],
        Vec::new(),
    )
    .expect("dismissed");
    let removed = signals_until(&mut watcher, |signal| {
        signal.member().map(ToString::to_string).as_deref() == Some(REMOVED)
    });
    assert_eq!(
        removed
            .last()
            .and_then(|signal| signal.body().ok()?[0].string().map(str::to_owned)),
        Some(id)
    );
    // The watcher gone too: the service follows, and answers on.
    drop(watcher);
    let mut later = bus.connect();
    let body = call(&mut later, "List", Vec::new(), Vec::new()).expect("listed");
    assert_eq!(read_list(&body[0]), Vec::new());
    let said = ended(bus, thread);
    assert!(said.starts_with("<3>ended: "), "{said}");
}

/// Verifies: REQ-OPS-15. Technique: scenario. Oracle: specification (the
/// notification server's call, as GLib's `GNotification` makes it).
#[test]
fn work_that_waits_for_the_person_is_announced_to_the_notification_server_as_the_service_starts() {
    let place = Place::new(HOST);
    let id = place.journal(1, &[begun(&place, EARLIER, 1, files())]);
    let bus = Bus::start("operations");
    let mut server = bus.connect();
    assert_eq!(
        server
            .request_name(NOTIFICATIONS, 4, PATIENCE)
            .expect("the name"),
        1
    );
    let runner = Arc::new(Gated::default());
    let thread = served(&bus, bus.connect(), &place, uid(), &runner);
    // The bus's own signals to the new owner come first.
    let call = loop {
        let message = server
            .receive(PATIENCE)
            .expect("received")
            .expect("a call in time");
        if message.kind() == MessageKind::MethodCall {
            break message;
        }
    };
    assert_eq!(
        call.member().map(ToString::to_string).as_deref(),
        Some("AddNotification")
    );
    asks_the_person(&call, &id);
    let said = ended(bus, thread);
    assert!(
        said.starts_with(&format!(
            "<6>[{}] {id}: waits for the person: restart\n",
            OPERATIONS_WORK_FOUND.name
        )),
        "{said}"
    );
}

/// Verifies: REQ-OPS-15. Technique: error guessing. Oracle: specification.
#[test]
fn a_service_whose_name_another_holds_ends_saying_so() {
    let place = Place::new(HOST);
    let bus = Bus::start("operations");
    let mut other = bus.connect();
    assert_eq!(other.request_name(NAME, 4, PATIENCE).expect("the name"), 1);
    let runner = Arc::new(Gated::default());
    let (ping, ended) = make_ping().expect("a ping");
    let mut service = service_pinged(&place, &runner, Store::default(), BOOT, ping);
    let signals = Signals::new(&[]).expect("a source of no signals");
    let mut connection = bus.connect();
    let mut out: Vec<u8> = Vec::new();
    let served = serving::serve(
        &mut service,
        &mut connection,
        (signals, ended),
        Vec::new(),
        &mut out,
    );
    assert_eq!(
        served.map_err(|error| error.to_string()),
        Err(format!("{NAME} has another owner on the session bus"))
    );
}

/// Verifies: REQ-OPS-15, REQ-OPS-16. Technique: state-transition (a
/// discard handed another folder than the work's, then its own).
/// Oracle: the coordinator's R45-2 note -- what is left in a folder is
/// never let go silently: shown, not dismissed, until a discard there
/// removes it.
#[test]
fn what_a_discard_could_not_remove_stays_shown_until_one_in_its_own_folder_does() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    runner.close("copy_file");
    let id = copy(&mut service, &place);
    // Stopped once it wrote beneath its staging name.
    eventually("nothing staged", || {
        place
            .copied()
            .iter()
            .any(|name| name.starts_with(".atomos-partial-"))
    });
    service.stop();
    runner.open("copy_file");
    idle(&mut service);
    assert_eq!(state_of(&mut service, &id), "interrupted");
    drop(service);
    let mut service = self::service(&place, &runner, BOOT);
    let _ = service.recover(Vec::new());
    let staged = place.to().join(
        place
            .copied()
            .into_iter()
            .find(|name| name.starts_with(".atomos-partial-"))
            .expect("staged"),
    );
    // Another folder handed: nothing removed there, and the work shown
    // as left, with why.
    let elsewhere = place.path().join("elsewhere");
    fs::create_dir(&elsewhere).expect("made");
    ask_as(
        &mut service,
        app(),
        "Discard",
        interface::discarded(&id),
        proven(&elsewhere),
    )
    .expect("asked");
    idle(&mut service);
    let listed = listed(&mut service);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].1, "failed");
    assert!(
        listed[0].2.starts_with(&format!(
            "what it wrote may be left under hidden names in {}: ",
            place.to().display()
        )) && listed[0]
            .2
            .ends_with("is another folder than the copy began in"),
        "{listed:?}"
    );
    assert!(staged.exists());
    assert_eq!(
        ask(&mut service, "Dismiss", vec![id.as_str().into()]),
        Err(WRONG.to_owned())
    );
    // Its own folder: removed, and gone.
    discard(&mut service, &place, &id).expect("discarded");
    idle(&mut service);
    assert_eq!(state_of(&mut service, &id), "gone");
    assert!(!staged.exists());
    assert_eq!(place.journal_names(), Vec::<String>::new());
}

/// Verifies: REQ-OPS-4, REQ-OPS-16. Technique: error guessing (the helper
/// breaks once it recorded its end) and a queue of one device. Oracle:
/// specification -- the end it recorded stands, once; the next work on
/// the device runs once the first ended.
#[test]
fn a_run_that_breaks_after_it_recorded_its_end_keeps_that_end_and_the_next_work_runs() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    runner.close("start");
    runner.break_after_next("the copy's helper ended unasked: killed by SIGSEGV");
    let first = copy(&mut service, &place);
    let second = copy(&mut service, &place);
    assert_eq!(state_of(&mut service, &second), "queued");
    runner.open("start");
    until(&mut service, &first, "finished");
    // The second, on the same device, refused as the album's name is
    // taken by the first's copy.
    until(&mut service, &second, "failed");
    idle(&mut service);
    let ended = place
        .records(&first)
        .into_iter()
        .filter(|record| matches!(record, Record::Ended(_)))
        .collect::<Vec<_>>();
    assert_eq!(ended, [Record::Ended(Outcome::Finished)]);
    assert_eq!(place.copied(), ["album"]);
}

/// Verifies: REQ-OPS-14. Technique: error guessing (a call that names no
/// interface or member; journals that refuse what is written to them as
/// a queued work is cancelled, a discarded one removed and a waiting one
/// interrupted). Oracle: specification -- refused or said, each.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn journals_that_refuse_writing_are_said_as_a_work_is_cancelled_discarded_or_interrupted() {
    let place = Place::new(HOST);
    let runner = Arc::new(Gated::default());
    let mut service = service(&place, &runner, BOOT);
    let unnamed = Message::method_call(PATH, "Copy")
        .and_then(|call| call.with_sender(":1.1"))
        .and_then(|call| call.encode(NonZeroU32::MIN))
        .and_then(|bytes| Message::read(&bytes))
        .expect("a call");
    let answer = service.answer(&unnamed, Vec::new(), Ok(app()));
    assert_eq!(
        replied(&answer),
        Err("org.freedesktop.DBus.Error.UnknownMethod".to_owned())
    );
    runner.close("start");
    let running = copy(&mut service, &place);
    let waiting = copy(&mut service, &place);
    let journal = |id: &str| place.journals().join(format!("{id}.journal"));
    fs::set_permissions(journal(&waiting), fs::Permissions::from_mode(0o400)).expect("read-only");
    let refused = ask(&mut service, "Cancel", vec![waiting.as_str().into()]);
    assert_eq!(refused, Err("org.freedesktop.DBus.Error.Failed".to_owned()));
    assert_eq!(state_of(&mut service, &waiting), "queued");
    service.stop();
    let lines = said(&mut service);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with(&format!("recording in {}", journal(&waiting).display()))),
        "{lines:?}"
    );
    runner.open("start");
    idle(&mut service);
    // Discarded with its journals' folder read-only: its staging removed,
    // its journal not, and it stays shown as left.
    fs::set_permissions(place.journals(), fs::Permissions::from_mode(0o500)).expect("read-only");
    discard(&mut service, &place, &running).expect("discarded");
    idle(&mut service);
    let listed = listed(&mut service);
    let left = listed
        .iter()
        .find(|(id, _, _)| *id == running)
        .expect("still shown");
    assert_eq!(left.1, "failed");
    assert!(
        left.2.ends_with(": its journal could not be removed"),
        "{left:?}"
    );
    fs::set_permissions(place.journals(), fs::Permissions::from_mode(0o700)).expect("writable");
}

/// Verifies: REQ-OPS-14. Technique: boundary (as many watchers as one
/// caller may hold, gone from the bus, and as many again, and one more).
/// Oracle: specification.
#[test]
fn watchers_gone_from_the_bus_make_room_for_as_many_again() {
    let place = Place::new(HOST);
    let bus = Bus::start("operations");
    let runner = Arc::new(Gated::default());
    let thread = served(&bus, bus.connect(), &place, uid(), &runner);
    let watch = |connection: &mut Connection| {
        call(connection, "Watch", Vec::new(), Vec::new())
            .map(drop)
            .map_err(|error| atomos_error::said(&error))
    };
    let first: Vec<_> = (0..WATCHERS_OF_A_CALLER).map(|_| bus.connect()).collect();
    let mut names = Vec::new();
    for mut connection in first {
        assert_eq!(watch(&mut connection), Ok(()));
        names.push(connection.unique_name().to_string());
    }
    // Gone from the bus, each is no longer followed: as many again watch,
    // and one more does not. The bus tells the service of each going
    // before it hands on a call sent after the bus said so.
    for name in &names {
        owner_until(&bus, name, false);
    }
    let mut again: Vec<_> = (0..=WATCHERS_OF_A_CALLER).map(|_| bus.connect()).collect();
    let mut last = again.pop().expect("one more");
    for connection in &mut again {
        assert_eq!(watch(connection), Ok(()));
    }
    assert!(matches!(
        watch(&mut last),
        Err(said) if said.contains("LimitsExceeded")
    ));
    drop(again);
    let _ = ended(bus, thread);
}
