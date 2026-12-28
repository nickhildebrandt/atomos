// SPDX-License-Identifier: Apache-2.0

//! The service on a bus of the test's own (`atomos_realtime::service`):
//! RealtimeKit's interface answered, its properties said, a thread of this
//! test process -- standing as a person's sound server, by the files that
//! say who it is, written under the test's own directory -- granted, every
//! other call refused, each said in the journal, and every user held to the
//! limit of calls. The scheduling is set by a scheduler of the test's own
//! that keeps what it was asked: no test holds `CAP_SYS_NICE`.

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::owner::Followed;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{INTROSPECTABLE, PEER, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_journal::entry::FieldName;
use atomos_journal::message::realtime::{
    REALTIME_CALLER_AWAY, REALTIME_CALLS_LIMITED, REALTIME_GRANTED, REALTIME_REFUSED,
    REALTIME_STARVATION, REALTIME_UNGUARDED,
};
use atomos_journal::notify;
use atomos_journal::{Priority, Recorded, Recording};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::Roots;
use atomos_realtime::caller::SOUND_SERVER;
use atomos_realtime::canary::{CHEEP, UNHEARD_WORDS, Watch};
use atomos_realtime::grant::{ORDINARY, granted};
use atomos_realtime::held::Threads;
use atomos_realtime::service::{
    self, ASKER, Bounds, INTERFACE, NAME, PATH, PRIORITY, PROCESS, Settings, THREAD, USER,
};
use atomos_syscall::process::{PidfdFlags, sched_getaffinity, sched_setaffinity};
use atomos_syscall_process::process::Pid;
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::peers::{own_uid, written};
use atomos_testkit::timeout::Timeout;

use common::{Kept, PATIENCE, a_thread, answered, call, desktop};

/// The person at seat0's screen, their display session `c1`.
const SEATED: &str = "STATE=active\nDISPLAY=c1\nSEATS=seat0\n";

/// What a test stands the machine in by: the files that say this process
/// is the sound server of the person at the screen, and the kernel's files
/// that say `thread` is its own and its realtime time bounded.
struct Machine {
    _directory: tempfile::TempDir,
    roots: Roots,
    proc: PathBuf,
}

impl Machine {
    fn new(thread: i32) -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let uid = own_uid();
        let pid = std::process::id();
        let written = written(
            directory.path(),
            (uid, pid),
            &[&SOUND_SERVER.group(uid)],
            Some("active"),
        );
        std::fs::write(written.users.join(uid.to_string()), SEATED).expect("the person");
        std::fs::write(written.sessions.join("c1"), desktop(uid, 7, "active"))
            .expect("their session");
        let proc = directory.path().join("proc");
        let process = proc.join(pid.to_string());
        std::fs::create_dir_all(process.join("task").join(thread.to_string())).expect("the thread");
        std::fs::write(
            process.join("limits"),
            "Max realtime timeout      200000               200000               us\n",
        )
        .expect("its limits");
        Self {
            _directory: directory,
            roots: Roots {
                groups: written.groups,
                users: written.users,
                sessions: written.sessions,
            },
            proc,
        }
    }

    /// The person's record, as logind keeps it.
    fn person(&self) -> PathBuf {
        self.roots.users.join(own_uid().to_string())
    }

    /// `thread` this process's as well, as its task list says.
    fn owns(&self, thread: i32) {
        std::fs::create_dir_all(
            self.proc
                .join(std::process::id().to_string())
                .join("task")
                .join(thread.to_string()),
        )
        .expect("the thread");
    }

    /// This process the leader of the desktop session `c1` in the
    /// foreground of seat0, as logind's record and its scope say: the
    /// compositor.
    fn lead_the_session(&self) {
        let uid = own_uid();
        let pid = std::process::id();
        std::fs::write(self.roots.sessions.join("c1"), desktop(uid, pid, "active"))
            .expect("a record");
        let scope = self
            .roots
            .groups
            .join(format!("user.slice/user-{uid}.slice/session-c1.scope"));
        std::fs::create_dir_all(&scope).expect("a scope");
        std::fs::write(scope.join("cgroup.procs"), format!("{pid}\n")).expect("its processes");
    }
}

/// A thread of this process that runs until its sender is dropped, by
/// its number as a call names it.
fn a_running_thread() -> (i32, std::thread::JoinHandle<()>, mpsc::Sender<()>) {
    let (thread, handle, sender) = a_thread();
    (thread.as_raw_nonzero().get(), handle, sender)
}

/// The canary as the tests that are not about it watch it: never found
/// starved, so that a test thread slowed by a loaded machine demotes
/// nothing another test granted.
fn unwatched() -> Watch {
    Watch {
        starved: std::time::Duration::from_secs(3600),
        ..Watch::default()
    }
}

/// How the service is served: the bounds callers are held to, the
/// canary's watch and the clock.
#[derive(Clone, Copy)]
struct Served {
    bounds: Bounds,
    watch: Watch,
    clock: fn() -> Instant,
    /// How long systemd waits for the service's sign of life, if it
    /// watches.
    watchdog: Option<Duration>,
}

impl Default for Served {
    /// The service's bounds, the canary [`unwatched`], the machine's clock,
    /// no watchdog of systemd's.
    fn default() -> Self {
        Self {
            bounds: Bounds::default(),
            watch: unwatched(),
            clock: Instant::now,
            watchdog: None,
        }
    }
}

/// The service served on `bus` over `connection` for as long as `driven`
/// drives it -- the bus stopped afterwards -- with `roots` and `proc` the
/// machine and `kept` the scheduler: what it said, and how it ended.
fn served(
    bus: &mut Bus,
    connection: Connection,
    machine: &Machine,
    kept: &Kept,
    driven: impl FnOnce(&mut Bus),
) -> (Result<(), service::Error>, Recording) {
    served_within(bus, connection, machine, kept, Served::default(), driven)
}

/// [`served`] as `served` says. Should `driven` fail, the bus is stopped
/// all the same, so that the service ends and the failure is told -- the
/// test's own first, before a bus that failed under it as well.
fn served_within(
    bus: &mut Bus,
    connection: Connection,
    machine: &Machine,
    kept: &Kept,
    served: Served,
    driven: impl FnOnce(&mut Bus),
) -> (Result<(), service::Error>, Recording) {
    std::thread::scope(|scope| {
        let told = served
            .watchdog
            .map_or_else(notify::Told::default, notify::Told::watched);
        let mut systemd = told.clone();
        let serving = scope.spawn(move || {
            let mut connection = connection;
            let settings = Settings {
                roots: machine.roots.clone(),
                proc: machine.proc.clone(),
                scheduler: kept,
                patience: PATIENCE,
                bounds: served.bounds,
                watch: served.watch,
                clock: served.clock,
            };
            let mut journal = Recording::default();
            let ended = service::serve(&mut connection, &settings, &mut journal, &mut systemd);
            (ended, journal)
        });
        // Its name is its own before it is asked anything.
        let _ = told.awaited("READY=1", Timeout::Start.duration());
        let drove = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| driven(bus)));
        // Its verdict kept apart: a bus whose loop failed under the test
        // fails it too, but is told after the test's own failure.
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| bus.stop()));
        let ended = serving.join().expect("the service's thread");
        if let Err(failure) = drove.and(stopped) {
            std::panic::resume_unwind(failure);
        }
        ended
    })
}

/// The values of the field `name` of `entry`, in order.
fn values(entry: &Recorded, name: &FieldName) -> Vec<String> {
    entry
        .fields
        .iter()
        .filter(|(field, _)| field == name.word())
        .map(|(_, value)| value.clone())
        .collect()
}

/// Each entry `journal` holds: its message's name, its priority, and the
/// values of each of `fields` it carries, in order (decision 0256: a test
/// matches an identity and its data, never prose).
fn entries(
    journal: &Recording,
    fields: &[FieldName],
) -> Vec<(&'static str, Priority, Vec<String>)> {
    journal
        .entries
        .iter()
        .map(|entry| {
            (
                entry.message.map_or("-", |message| message.id),
                entry.priority,
                fields.iter().flat_map(|name| values(entry, name)).collect(),
            )
        })
        .collect()
}

/// An entry as [`entries`] reads it: `message`'s name at `priority`, with
/// `values`.
fn entry(
    message: &atomos_catalogue::Entry,
    priority: Priority,
    values: &[&dyn ToString],
) -> (&'static str, Priority, Vec<String>) {
    (
        message.id,
        priority,
        values.iter().map(|value| value.to_string()).collect(),
    )
}
/// Requirement: D-20261224-1434-20 item 1 and REQ-OBSERVE-392 -- the
/// service tells systemd it is ready once its name is its own, then that
/// it is alive while it works, from the loop that answers, and rests once
/// a whole beat brought nothing: no call comes, and it is woken for
/// systemd no more. Technique: the service served on a bus of the test's
/// own, watched for 40 ms, nothing asked of it; the breaker, the same
/// unwatched, which tells systemd nothing past its readiness. Oracle: the
/// words systemd was told, in order (`atomos_journal::notify::Watch`).
#[test]
fn the_service_rests_while_nothing_is_asked_where_it_is_watched() {
    for watchdog in [Some(Duration::from_millis(40)), None] {
        let mut bus = Bus::start("realtime");
        let machine = Machine::new(1);
        let kept = Kept::default();
        let connection = bus.connect();
        let told = watchdog.map_or_else(notify::Told::default, notify::Told::watched);
        let mut systemd = told.clone();
        std::thread::scope(|scope| {
            let serving = scope.spawn(|| {
                let mut connection = connection;
                let settings = Settings {
                    roots: machine.roots.clone(),
                    proc: machine.proc.clone(),
                    scheduler: &kept,
                    patience: PATIENCE,
                    bounds: Bounds::default(),
                    watch: unwatched(),
                    clock: Instant::now,
                };
                let mut journal = Recording::default();
                service::serve(&mut connection, &settings, &mut journal, &mut systemd)
            });
            let ready = told.awaited("READY=1", Timeout::Start.duration());
            // Watched, its rest, within the time an answer has; unwatched,
            // every word told until the service ended. The bus stops
            // before either is judged, so that the service ends whatever
            // came.
            let rested =
                watchdog.map(|_| told.awaited(notify::RESTING, Timeout::Answer.duration()));
            bus.stop();
            serving
                .join()
                .expect("the service's thread")
                .expect("ended with its bus");
            assert!(ready.is_ok(), "{ready:?}");
            if let Some(rested) = rested {
                rested.expect("its rest");
            }
            let states = told.states();
            assert_eq!(states.first().map(String::as_str), Some("READY=1"));
            let then = states.get(1..).unwrap_or_default();
            // Alive while it works, its rest, and the watchdog's time told
            // again as the bus's end wakes it.
            assert!(
                then.iter().all(
                    |word| [notify::ALIVE, notify::RESTING, "WATCHDOG_USEC=40000"]
                        .contains(&word.as_str())
                ),
                "watched for {watchdog:?}: {then:?}"
            );
            assert_eq!(
                then.iter().any(|word| word == notify::RESTING),
                watchdog.is_some(),
                "watched for {watchdog:?}: {then:?}"
            );
        });
    }
}

/// A call of the service's interface.
fn of_the_service(member: &str, body: Vec<Value>) -> Message {
    call(NAME, PATH, INTERFACE, member, body)
}

/// A call of `Properties`'.
fn of_the_properties(member: &str, body: Vec<Value>) -> Message {
    call(NAME, PATH, PROPERTIES, member, body)
}

/// The error the service refuses with, and its text.
fn denied(text: &str) -> Result<Vec<Value>, (String, String)> {
    Err((
        "org.freedesktop.DBus.Error.AccessDenied".to_owned(),
        text.to_owned(),
    ))
}

#[test]
fn the_service_says_its_bounds_and_no_other_property() {
    let mut bus = Bus::start("realtime");
    let machine = Machine::new(1);
    let kept = Kept::default();
    let connection = bus.connect();
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        for (name, value) in [
            ("MaxRealtimePriority", Value::Int32(20)),
            ("MinNiceLevel", Value::Int32(0)),
            ("RTTimeUSecMax", Value::Int64(200_000)),
        ] {
            assert_eq!(
                answered(
                    &mut client,
                    &of_the_properties("Get", vec![INTERFACE.word().into(), name.into()])
                ),
                Ok(vec![Value::Variant(Box::new(value))]),
                "{name}"
            );
        }
        let all = answered(
            &mut client,
            &of_the_properties("GetAll", vec![INTERFACE.word().into()]),
        )
        .expect("every property");
        let all = all.first().and_then(Value::array).expect("a dictionary");
        assert_eq!(all.items().len(), 3);
        assert_eq!(
            all.entry("RTTimeUSecMax").and_then(Value::variant),
            Some(&Value::Int64(200_000))
        );
        let unknown = |name: &str, text: &str| {
            Err((
                format!("org.freedesktop.DBus.Error.{name}"),
                text.to_owned(),
            ))
        };
        // Another interface's: the object has none.
        assert_eq!(
            answered(
                &mut client,
                &of_the_properties("GetAll", vec!["org.example.Other".into()]),
            ),
            unknown("UnknownInterface", "the object has no such interface")
        );
        assert_eq!(
            answered(
                &mut client,
                &of_the_properties("Get", vec![INTERFACE.word().into(), "Users".into()])
            ),
            unknown(
                "UnknownProperty",
                "the interface org.freedesktop.RealtimeKit1 has no such property"
            )
        );
        assert_eq!(
            answered(
                &mut client,
                &of_the_properties("Get", vec![INTERFACE.word().into()])
            ),
            unknown(
                "InvalidArgs",
                "Get of org.freedesktop.DBus.Properties takes (ss)"
            )
        );
        assert_eq!(
            answered(
                &mut client,
                &of_the_properties(
                    "Set",
                    vec![
                        INTERFACE.word().into(),
                        "MinNiceLevel".into(),
                        Value::Variant(Box::new(Value::Int32(-15)))
                    ]
                )
            ),
            unknown(
                "PropertyReadOnly",
                "MinNiceLevel of org.freedesktop.RealtimeKit1 is read alone"
            )
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(journal, Recording::default());
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn the_service_says_itself_and_answers_nothing_but_its_methods() {
    let mut bus = Bus::start("realtime");
    let machine = Machine::new(1);
    let kept = Kept::default();
    let connection = bus.connect();
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        let unknown = |name: &str, text: &str| {
            Err((
                format!("org.freedesktop.DBus.Error.{name}"),
                text.to_owned(),
            ))
        };
        let described = answered(
            &mut client,
            &call(NAME, PATH, INTROSPECTABLE, "Introspect", Vec::new()),
        )
        .expect("described");
        let described = described.first().and_then(Value::string).expect("a text");
        assert!(
            described.starts_with("<!DOCTYPE node PUBLIC"),
            "{described}"
        );
        assert!(
            described.contains("<method name=\"MakeThreadRealtimeWithPID\">"),
            "{described}"
        );
        assert_eq!(
            answered(&mut client, &call(NAME, "/", PEER, "Ping", Vec::new())),
            Ok(Vec::new())
        );
        assert_eq!(
            answered(&mut client, &of_the_service("ResetAll", Vec::new())),
            unknown(
                "UnknownMethod",
                "the interface org.freedesktop.RealtimeKit1 has no such method"
            )
        );
        // A raised nice level is not granted.
        assert_eq!(
            answered(
                &mut client,
                &of_the_service(
                    "MakeThreadHighPriority",
                    vec![1_u64.into(), (-11_i32).into()]
                )
            ),
            denied("a raised nice level is not granted: realtime scheduling alone is")
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(
        entries(&journal, &[USER, THREAD]),
        [entry(&REALTIME_REFUSED, Priority::Notice, &[&own_uid()])]
    );
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn the_sound_server_s_thread_is_granted_and_said() {
    let mut bus = Bus::start("realtime");
    let (thread, handle, sender) = a_running_thread();
    let machine = Machine::new(thread);
    let kept = Kept::default();
    let connection = bus.connect();
    let pid = std::process::id();
    let uid = own_uid();
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        // As PipeWire asks: its own process named.
        assert_eq!(
            answered(
                &mut client,
                &of_the_service(
                    "MakeThreadRealtimeWithPID",
                    vec![
                        u64::from(pid).into(),
                        u64::from(thread.cast_unsigned()).into(),
                        20_u32.into()
                    ]
                )
            ),
            Ok(Vec::new())
        );
        // As a caller in the same namespace may: the thread alone.
        assert_eq!(
            answered(
                &mut client,
                &of_the_service(
                    "MakeThreadRealtime",
                    vec![u64::from(thread.cast_unsigned()).into(), 1_u32.into()]
                )
            ),
            Ok(Vec::new())
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), [(thread, granted(20)), (thread, granted(1))]);
    let fields = [USER, THREAD, PROCESS, PRIORITY, ASKER];
    assert_eq!(
        entries(&journal, &fields),
        [20, 1].map(|priority| entry(
            &REALTIME_GRANTED,
            Priority::Info,
            &[&uid, &thread, &pid, &priority, &"sound-server"]
        ))
    );
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn a_call_not_granted_is_refused_and_said() {
    let mut bus = Bus::start("realtime");
    let (thread, handle, sender) = a_running_thread();
    let machine = Machine::new(thread);
    let kept = Kept::default();
    let connection = bus.connect();
    let pid = std::process::id();
    let uid = own_uid();
    let numbered = u64::from(thread.cast_unsigned());
    let person = machine.person();
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        let mut asked = |body: Vec<Value>| {
            let member = if body.len() == 3 {
                "MakeThreadRealtimeWithPID"
            } else {
                "MakeThreadRealtime"
            };
            answered(&mut client, &of_the_service(member, body))
        };
        assert_eq!(
            asked(vec![numbered.into(), 21_u32.into()]),
            denied("priority 21 is outside 1 to 20")
        );
        assert_eq!(
            asked(vec![0_u64.into(), 5_u32.into()]),
            denied("0 is no thread's number")
        );
        assert_eq!(
            asked(vec![1_u64.into(), numbered.into(), 5_u32.into()]),
            denied(&format!(
                "the call names process 1, not the caller's own, {pid}"
            ))
        );
        // Refused by the interface's description, its caller judged,
        // counted and said as every other's.
        assert_eq!(
            asked(vec![numbered.into(), 5_i32.into()]),
            Err((
                "org.freedesktop.DBus.Error.InvalidArgs".to_owned(),
                "MakeThreadRealtime of org.freedesktop.RealtimeKit1 takes (tu)".to_owned()
            ))
        );
        // The person no longer at the screen.
        std::fs::write(&person, "STATE=active\n").expect("written");
        assert_eq!(
            asked(vec![numbered.into(), 5_u32.into()]),
            denied(&format!("user {uid} is at no seat's screen"))
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), Vec::new());
    // Each refused, of the user, the thread asked for and the caller's
    // process; the arguments that do not read name no thread; the person
    // away from the screen is said apart.
    let refused = |thread: u64| entry(&REALTIME_REFUSED, Priority::Notice, &[&uid, &thread, &pid]);
    assert_eq!(
        entries(&journal, &[USER, THREAD, PROCESS]),
        [
            refused(numbered),
            refused(0),
            refused(numbered),
            entry(&REALTIME_REFUSED, Priority::Notice, &[&uid]),
            entry(
                &REALTIME_CALLER_AWAY,
                Priority::Notice,
                &[&uid, &numbered, &pid]
            ),
        ]
    );
    drop(sender);
    handle.join().expect("ended");
}

/// logind's name on the system bus.
const LOGIND: &str = "org.freedesktop.login1";

/// Where logind keeps its seats' objects.
const SEATS: &str = "/org/freedesktop/login1/seat";

/// A seat's interface, whose properties a seat's signal names.
const SEAT: &str = "org.freedesktop.login1.Seat";

/// logind on the test's bus: a connection holding its name, which says a
/// seat's properties changed as logind says it, and answers whatever it is
/// asked.
struct Logind(Connection);

impl Logind {
    /// logind's name, held on `bus`.
    fn on(bus: &Bus) -> Self {
        let mut connection = bus.connect();
        let name = ReverseDomainName::standard(Standard::FreeDesktop, LOGIND);
        assert_eq!(
            connection.request_name(name, 4, PATIENCE).expect("asked"),
            1,
            "logind's name held"
        );
        Self(connection)
    }

    /// seat0's active session said changed, to everyone who asked.
    fn seat_changed(&mut self) {
        let changed = Array::variant_dictionary([("ActiveSession".to_owned(), Value::from("c1"))]);
        let signal = Message::signal(&format!("{SEATS}/seat0"), PROPERTIES, "PropertiesChanged")
            .and_then(|signal| {
                signal.with_body(vec![
                    SEAT.into(),
                    Value::Array(changed),
                    Value::Array(Array::new(Type::String, Vec::new()).expect("an array")),
                ])
            })
            .expect("a signal");
        self.0.send(&signal, PATIENCE).expect("sent");
    }

    /// Its unique name on the bus, which the test's own asks of it name.
    fn name(&self) -> String {
        self.0.unique_name().to_string()
    }

    /// logind answering on a thread of its own for as long as the test
    /// drives it: the service's `Ping`, whenever one comes; the test's
    /// `SeatChanged`, seat0's active session said changed to everyone who
    /// asked before it is answered; and the test's `Stop`, answered last.
    fn answers_until_stopped(mut self) {
        loop {
            let came = self
                .0
                .receive(Timeout::Start.duration())
                .expect("read")
                .expect("the test's word to logind");
            if came.kind() != Kind::MethodCall {
                continue;
            }
            let member = came.member().map(ToString::to_string);
            if member.as_deref() == Some("SeatChanged") {
                self.seat_changed();
            }
            let answer = Message::method_return(&came).expect("an answer");
            self.0.send(&answer, PATIENCE).expect("answered");
            if member.as_deref() == Some("Stop") {
                return;
            }
        }
    }
}

/// `member` asked of the test's logind, `logind` its unique name, and
/// answered.
fn told(client: &mut Connection, logind: &str, member: &str) {
    let ask = Message::method_call("/", member)
        .and_then(|call| call.with_destination(logind))
        .expect("an ask");
    client.call(&ask, PATIENCE).expect("logind answered");
}

/// A call the service answers itself answered to `client`: everything
/// the service was told before it is done. `Peer.Ping` would not say so:
/// the connection answers it as it reads, before the service judges what
/// it read with it (`atomos_dbus::served`).
fn answered_by_the_service(client: &mut Connection) {
    assert!(answered(client, &bound()).is_ok(), "the service answered");
}

/// A call of the service's own: its bound `MaxRealtimePriority` asked.
fn bound() -> Message {
    of_the_properties(
        "Get",
        vec![INTERFACE.word().into(), "MaxRealtimePriority".into()],
    )
}

#[test]
fn a_sound_server_refused_while_its_session_opens_is_granted_once_logind_saves_it_active() {
    // Requirement (the coordinator's ruling of 2026-12-30 on block
    // sessionunits' QEMU run q10): a sound server that asked while its
    // person's session was at the seat but logind's record of it said
    // `STATE=opening` -- as logind saves it until the session's scope has
    // started -- is granted once the record says `active`, whether or not
    // logind says anything of the seat after it. Technique: state
    // transition, with its breaker: logind's word of the seat while the
    // record still says opening grants nothing. Oracle: the scheduler's
    // record and the journal's entries.
    let mut bus = Bus::start("realtime");
    let (thread, handle, sender) = a_running_thread();
    let machine = Machine::new(thread);
    let kept = Kept::default();
    let connection = bus.connect();
    let pid = std::process::id();
    let uid = own_uid();
    let session = machine.roots.sessions.join("c1");
    std::fs::write(&session, desktop(uid, 7, "opening")).expect("opening");
    let mut granted_once_saved = Vec::new();
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let logind = Logind::on(bus);
        let name = logind.name();
        let mut client = bus.connect();
        std::thread::scope(|scope| {
            let answering = scope.spawn(move || logind.answers_until_stopped());
            assert_eq!(
                answered(&mut client, &asked_by_pipewire(pid, thread)),
                denied(&format!("user {uid} is at no seat's screen"))
            );
            // logind's word of the seat, its record still opening.
            told(&mut client, &name, "SeatChanged");
            answered_by_the_service(&mut client);
            assert_eq!(kept.asked(), Vec::new());
            // The record saved active, and no word of the seat after it.
            std::fs::write(&session, desktop(uid, 7, "active")).expect("active");
            answered_by_the_service(&mut client);
            granted_once_saved = kept.asked();
            told(&mut client, &name, "Stop");
            answering.join().expect("logind answered");
        });
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(granted_once_saved, [(thread, granted(20))]);
    let numbered = u64::from(thread.cast_unsigned());
    assert_eq!(
        entries(&journal, &[USER, THREAD, PROCESS, PRIORITY, ASKER]),
        [
            entry(
                &REALTIME_CALLER_AWAY,
                Priority::Notice,
                &[&uid, &numbered, &pid]
            ),
            entry(
                &REALTIME_GRANTED,
                Priority::Info,
                &[&uid, &thread, &pid, &20, &"sound-server"],
            ),
        ]
    );
    drop(sender);
    handle.join().expect("ended");
}

/// PipeWire's ask for `thread` of its process `pid` at priority 20, as
/// it names its own process.
fn asked_by_pipewire(pid: u32, thread: i32) -> Message {
    of_the_service(
        "MakeThreadRealtimeWithPID",
        vec![
            u64::from(pid).into(),
            u64::from(thread.cast_unsigned()).into(),
            20_u32.into(),
        ],
    )
}

#[test]
fn a_sound_server_refused_at_no_screen_is_granted_once_its_person_comes_to_it() {
    // Requirement (the coordinator's rulings of 2026-12-30 on block
    // sessionunits): a sound server that asked while its person was at no
    // seat's screen is granted, with no call of its own, once logind saves
    // a record that says the person is at its screen -- the rule and the
    // refusal as they were --, and no more of its asks wait than it is
    // granted threads: the oldest let go, an ask for a thread asked for
    // before in its place. Technique: state transition and boundary (three
    // asks of three threads, two kept), with its breakers: a record saved
    // while the person is still away grants nothing, and one saved after
    // the grant grants nothing again. Oracle: the scheduler's record and
    // the journal's entries.
    let mut bus = Bus::start("realtime");
    let (first, first_handle, first_sender) = a_running_thread();
    let (second, second_handle, second_sender) = a_running_thread();
    let (third, third_handle, third_sender) = a_running_thread();
    let machine = Machine::new(first);
    machine.owns(second);
    machine.owns(third);
    let kept = Kept::default();
    let connection = bus.connect();
    let pid = std::process::id();
    let uid = own_uid();
    let numbered = |thread: i32| u64::from(thread.cast_unsigned());
    let person = machine.person();
    std::fs::write(&person, "STATE=active\n").expect("away from the screen");
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        // The second thread asked for twice: kept once.
        for thread in [first, second, second, third] {
            assert_eq!(
                answered(&mut client, &asked_by_pipewire(pid, thread)),
                denied(&format!("user {uid} is at no seat's screen"))
            );
        }
        // A record saved while the person is still away: judged again, and
        // still waiting.
        std::fs::write(&person, "STATE=active\n").expect("still away");
        answered_by_the_service(&mut client);
        assert_eq!(kept.asked(), Vec::new());
        // The person at the screen: the two kept granted, once; the next
        // record saved finds none waiting.
        std::fs::write(&person, SEATED).expect("at the screen");
        answered_by_the_service(&mut client);
        std::fs::write(&person, SEATED).expect("saved again");
        answered_by_the_service(&mut client);
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), [(second, granted(20)), (third, granted(20))]);
    let away = |thread: i32| {
        entry(
            &REALTIME_CALLER_AWAY,
            Priority::Notice,
            &[&uid, &numbered(thread), &pid],
        )
    };
    let granted_to = |thread: i32| {
        entry(
            &REALTIME_GRANTED,
            Priority::Info,
            &[&uid, &thread, &pid, &20, &"sound-server"],
        )
    };
    assert_eq!(
        entries(&journal, &[USER, THREAD, PROCESS, PRIORITY, ASKER]),
        [
            away(first),
            away(second),
            away(second),
            away(third),
            granted_to(second),
            granted_to(third),
        ]
    );
    for (sender, handle) in [
        (first_sender, first_handle),
        (second_sender, second_handle),
        (third_sender, third_handle),
    ] {
        drop(sender);
        handle.join().expect("ended");
    }
}

#[test]
fn a_service_whose_records_cannot_be_watched_ends_before_it_takes_its_name() {
    // Requirement: the service judges an ask kept again only as logind
    // saves a record, told by inotify(7); where the directory of the
    // records cannot be watched it ends, said, before it takes its name,
    // rather than keep asks it would never judge again. Technique: error
    // guessing -- logind's directory of sessions not there. Oracle: the
    // service's error, and its name still nobody's.
    let bus = Bus::start("realtime");
    let mut machine = Machine::new(1);
    machine.roots.sessions = machine.roots.sessions.join("absent");
    let kept = Kept::default();
    let mut connection = bus.connect();
    let settings = Settings {
        roots: machine.roots.clone(),
        proc: machine.proc.clone(),
        scheduler: &kept,
        patience: PATIENCE,
        bounds: Bounds::default(),
        watch: unwatched(),
        clock: Instant::now,
    };
    let mut journal = Recording::default();
    let ended = service::serve(
        &mut connection,
        &settings,
        &mut journal,
        &mut notify::Told::default(),
    );
    assert!(
        matches!(&ended, Err(service::Error::Records(_))),
        "{ended:?}"
    );
    let mut other = bus.connect();
    assert_eq!(other.name_owner(NAME, PATIENCE).expect("asked"), None);
}

#[test]
fn an_ask_kept_goes_with_its_caller_s_connection() {
    // Requirement (the coordinator's condition of 2026-12-31 on block
    // sessionunits, 3): an ask kept waiting has an end -- it goes when its
    // caller's connection to the bus goes, and the person coming to the
    // screen after it grants nothing. Technique: state transition. Oracle:
    // the scheduler's record and the journal's entries.
    let mut bus = Bus::start("realtime");
    let (thread, handle, sender) = a_running_thread();
    let machine = Machine::new(thread);
    let kept = Kept::default();
    let connection = bus.connect();
    let pid = std::process::id();
    let uid = own_uid();
    let person = machine.person();
    std::fs::write(&person, "STATE=active\n").expect("away from the screen");
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut asking = bus.connect();
        let gone = asking.unique_name().to_string();
        let mut client = bus.connect();
        // The bus's word that the asker's connection ended, followed by the
        // test as well: the service has it before the test's next call.
        let rule = atomos_dbus::matching::MatchRule::new()
            .kind(Kind::Signal)
            .member("NameOwnerChanged")
            .and_then(|rule| rule.argument(0, &gone))
            .expect("a rule");
        client.add_match(&rule, PATIENCE).expect("followed");
        assert_eq!(
            answered(&mut asking, &asked_by_pipewire(pid, thread)),
            denied(&format!("user {uid} is at no seat's screen"))
        );
        drop(asking);
        let until = Instant::now() + PATIENCE;
        while client
            .receive(until.saturating_duration_since(Instant::now()))
            .expect("read")
            .expect("the bus's word")
            .member()
            .map(ToString::to_string)
            .as_deref()
            != Some("NameOwnerChanged")
        {}
        std::fs::write(&person, SEATED).expect("at the screen");
        answered_by_the_service(&mut client);
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), Vec::new());
    let numbered = u64::from(thread.cast_unsigned());
    assert_eq!(
        entries(&journal, &[USER, THREAD, PROCESS]),
        [entry(
            &REALTIME_CALLER_AWAY,
            Priority::Notice,
            &[&uid, &numbered, &pid]
        )]
    );
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn an_ask_past_the_bound_of_asks_kept_is_refused_and_not_kept() {
    // Requirement (the coordinator's condition of 2026-12-31 on block
    // sessionunits, 3): the asks kept waiting are bounded, of every person
    // together (`MOST_KEPT`): past the bound a new ask is refused as it is
    // and not kept, and none kept before is let go for it. Technique:
    // boundary -- a bound of one, two asks. Oracle: the scheduler's record.
    let mut bus = Bus::start("realtime");
    let (first, first_handle, first_sender) = a_running_thread();
    let (second, second_handle, second_sender) = a_running_thread();
    let machine = Machine::new(first);
    machine.owns(second);
    let kept = Kept::default();
    let connection = bus.connect();
    let pid = std::process::id();
    let uid = own_uid();
    let person = machine.person();
    std::fs::write(&person, "STATE=active\n").expect("away from the screen");
    let bounded = Served {
        bounds: Bounds {
            kept: 1,
            ..Bounds::default()
        },
        ..Served::default()
    };
    let (ended, _) = served_within(&mut bus, connection, &machine, &kept, bounded, |bus| {
        let mut client = bus.connect();
        for thread in [first, second] {
            assert_eq!(
                answered(&mut client, &asked_by_pipewire(pid, thread)),
                denied(&format!("user {uid} is at no seat's screen"))
            );
        }
        std::fs::write(&person, SEATED).expect("at the screen");
        answered_by_the_service(&mut client);
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), [(first, granted(20))]);
    assert_eq!(service::MOST_KEPT, 32);
    for (sender, handle) in [(first_sender, first_handle), (second_sender, second_handle)] {
        drop(sender);
        handle.join().expect("ended");
    }
}

#[test]
fn a_service_whose_records_directory_goes_ends_said() {
    // Requirement: a directory of logind's records gone takes its watch
    // with it, and the service, which could judge no ask kept again, ends
    // with its error rather than serve on. Technique: error guessing.
    // Oracle: the service's error.
    let mut bus = Bus::start("realtime");
    let machine = Machine::new(1);
    let kept = Kept::default();
    let connection = bus.connect();
    let users = machine.roots.users.clone();
    let (ended, _) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        answered_by_the_service(&mut client);
        std::fs::remove_dir_all(&users).expect("gone");
        assert!(
            answered(&mut client, &bound()).is_err(),
            "the service answered on"
        );
    });
    assert!(matches!(ended, Err(service::Error::Unwatched)), "{ended:?}");
}

#[test]
fn a_user_asking_past_the_limit_is_refused_and_said_once() {
    let mut bus = Bus::start("realtime");
    let (thread, handle, sender) = a_running_thread();
    let machine = Machine::new(thread);
    let kept = Kept::default();
    let connection = bus.connect();
    let uid = own_uid();
    let numbered = u64::from(thread.cast_unsigned());
    let past = format!("user {uid} asked more than 25 times within 20 s");
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        let ask = of_the_service("MakeThreadRealtime", vec![numbered.into(), 3_u32.into()]);
        for _ in 0..25 {
            assert_eq!(answered(&mut client, &ask), Ok(Vec::new()));
        }
        for _ in 0..3 {
            assert_eq!(answered(&mut client, &ask), denied(&past));
        }
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked().len(), 25);
    // Twenty-five granted, then the limit said once, of the user.
    assert_eq!(journal.of(&REALTIME_GRANTED).len(), 25, "{journal:?}");
    let limited: Vec<_> = entries(&journal, &[USER])
        .into_iter()
        .filter(|(name, ..)| *name == REALTIME_CALLS_LIMITED.id)
        .collect();
    assert_eq!(
        limited,
        [entry(&REALTIME_CALLS_LIMITED, Priority::Notice, &[&uid])]
    );
    assert_eq!(journal.entries.len(), 26, "{journal:?}");
    drop(sender);
    handle.join().expect("ended");
}

/// Verifies: REQ-PERM-210, REQ-PERM-211. Technique: boundary -- as many
/// calls of arguments of neither form as the limit lets a user ask, then
/// one of the right form. Oracle: specification -- a call the interface's
/// description refuses is counted and said as every other.
#[test]
fn calls_of_neither_form_count_to_the_limit_and_are_said() {
    let mut bus = Bus::start("realtime");
    let machine = Machine::new(1);
    let kept = Kept::default();
    let connection = bus.connect();
    let uid = own_uid();
    let past = format!("user {uid} asked more than 25 times within 20 s");
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        let mistyped = of_the_service("MakeThreadRealtime", vec![1_u64.into(), 3_i32.into()]);
        for _ in 0..25 {
            assert_eq!(
                answered(&mut client, &mistyped),
                Err((
                    "org.freedesktop.DBus.Error.InvalidArgs".to_owned(),
                    "MakeThreadRealtime of org.freedesktop.RealtimeKit1 takes (tu)".to_owned()
                ))
            );
        }
        let ask = of_the_service("MakeThreadRealtime", vec![1_u64.into(), 3_u32.into()]);
        assert_eq!(answered(&mut client, &ask), denied(&past));
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), Vec::new());
    let mut said = vec![entry(&REALTIME_REFUSED, Priority::Notice, &[&uid]); 25];
    said.push(entry(&REALTIME_CALLS_LIMITED, Priority::Notice, &[&uid]));
    assert_eq!(entries(&journal, &[USER]), said);
}

#[test]
fn callers_gone_before_they_are_asked_about_are_refused_and_said_within_the_bound() {
    // The calls wait on the service's connection before the service runs:
    // their callers have left the bus by then, and the bus can say nothing
    // of them. One is said; past the bound of one call, that they are no
    // longer said; and nothing more.
    let mut bus = Bus::start("realtime");
    let machine = Machine::new(1);
    let kept = Kept::default();
    let connection = bus.connect();
    let service = connection.unique_name().to_string();
    for _ in 0..3 {
        let mut leaving = bus.connect();
        let left = leaving.unique_name().to_string();
        let ask = call(
            &service,
            PATH,
            INTERFACE,
            "MakeThreadRealtime",
            vec![42_u64.into(), 3_u32.into()],
        )
        .with_flags(Flags::NO_REPLY_EXPECTED);
        leaving.send(&ask, PATIENCE).expect("sent");
        drop(leaving);
        // Gone, as the bus says, before the service reads the call: its
        // name followed -- the bus's changes of it asked for before who
        // holds it -- until nobody does.
        let mut asking = bus.connect();
        let mut followed = Followed::follow(&mut asking, &left, PATIENCE).expect("followed");
        let until = Instant::now() + PATIENCE;
        while followed.owner().is_some() {
            let message = asking
                .receive(until.saturating_duration_since(Instant::now()))
                .expect("received")
                .unwrap_or_else(|| panic!("{left} never left"));
            followed.heard(&message);
        }
    }
    let bounds = Bounds {
        calls: 1,
        ..Bounds::default()
    };
    let (ended, journal) = served_within(
        &mut bus,
        connection,
        &machine,
        &kept,
        Served {
            bounds,
            ..Served::default()
        },
        |bus| {
            // A call after them is answered: the service ran on.
            let mut client = bus.connect();
            assert_eq!(
                answered(&mut client, &call(NAME, PATH, PEER, "Ping", Vec::new())),
                Ok(Vec::new())
            );
        },
    );
    assert!(ended.is_ok(), "{ended:?}");
    // Of no user: the bus could not tell who they were.
    assert_eq!(
        entries(&journal, &[USER, THREAD]),
        [
            entry(&REALTIME_REFUSED, Priority::Notice, &[]),
            entry(&REALTIME_CALLS_LIMITED, Priority::Notice, &[]),
        ]
    );
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn a_second_service_finds_the_name_taken_and_a_signal_is_passed_over() {
    let mut bus = Bus::start("realtime");
    let machine = Machine::new(1);
    let kept = Kept::default();
    let connection = bus.connect();
    let service = connection.unique_name().to_string();
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let settings = Settings {
            roots: machine.roots.clone(),
            proc: machine.proc.clone(),
            scheduler: &kept,
            patience: PATIENCE,
            bounds: Bounds::default(),
            watch: unwatched(),
            clock: Instant::now,
        };
        let mut second = bus.connect();
        let mut journal = Recording::default();
        let told = notify::Told::default();
        let taken = service::serve(&mut second, &settings, &mut journal, &mut told.clone());
        assert_eq!(
            told.states(),
            Vec::<String>::new(),
            "a second service is never ready"
        );
        assert_eq!(
            taken.map_err(|error| atomos_error::said(&error)),
            Err("org.freedesktop.RealtimeKit1 is owned by another process".to_owned())
        );
        // A signal sent to the service, and a call after it answered.
        let mut client = bus.connect();
        let signal = Message::signal(
            "/org/example",
            atomos_namespace::name!("Test", "Said"),
            "Said",
        )
        .and_then(|signal| signal.with_destination(&service))
        .expect("a signal");
        client.send(&signal, PATIENCE).expect("sent");
        assert_eq!(
            answered(&mut client, &call(NAME, PATH, PEER, "Ping", Vec::new())),
            Ok(Vec::new())
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(journal, Recording::default());
}

#[test]
fn the_system_bus_lets_the_policy_s_account_own_the_name_and_anybody_call_it() {
    let machine = Machine::new(1);
    let kept = Kept::default();
    // As the system bus has it, without the policy: the name is nobody's
    // to own, and the service ends refused.
    let mut refusing = Bus::configured("realtime", Configuration::system());
    let connection = refusing.connect();
    let (ended, journal) = served(&mut refusing, connection, &machine, &kept, |_| {});
    assert!(
        matches!(
            &ended,
            Err(service::Error::Bus(atomos_dbus::connection::Error::Refused { name, .. }))
                if name == "org.freedesktop.DBus.Error.AccessDenied"
        ),
        "{ended:?}"
    );
    assert_eq!(journal, Recording::default());
    // With the policy the image carries, its account the test's own: the
    // name is the service's, and a caller is answered.
    let mut bus = Bus::configured(
        "realtime",
        Configuration::system().policy(&service::policy(&own_uid().to_string())),
    );
    let connection = bus.connect();
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        assert_eq!(
            answered(
                &mut client,
                &of_the_properties(
                    "Get",
                    vec![INTERFACE.word().into(), "MaxRealtimePriority".into()]
                )
            ),
            Ok(vec![Value::Variant(Box::new(Value::Int32(20)))])
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(journal, Recording::default());
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn the_compositor_is_granted_its_kms_thread_s_priority_and_no_more() {
    let mut bus = Bus::start("realtime");
    let (thread, handle, sender) = a_running_thread();
    let machine = Machine::new(thread);
    machine.lead_the_session();
    let kept = Kept::default();
    let connection = bus.connect();
    let pid = std::process::id();
    let uid = own_uid();
    let numbered = u64::from(thread.cast_unsigned());
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        let mut asked = |priority: u32| {
            answered(
                &mut client,
                &of_the_service("MakeThreadRealtime", vec![numbered.into(), priority.into()]),
            )
        };
        assert_eq!(
            asked(2),
            denied("the compositor of session c1 is granted priority 1 at most, not 2")
        );
        assert_eq!(asked(1), Ok(Vec::new()));
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), [(thread, granted(1))]);
    assert_eq!(
        entries(&journal, &[USER, THREAD, PROCESS, PRIORITY, ASKER]),
        [
            entry(
                &REALTIME_REFUSED,
                Priority::Notice,
                &[&uid, &numbered, &pid]
            ),
            entry(
                &REALTIME_GRANTED,
                Priority::Info,
                &[&uid, &numbered, &pid, &1, &"compositor"]
            ),
        ]
    );
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn a_user_holding_the_most_threads_is_refused_another_until_one_ends() {
    let mut bus = Bus::start("realtime");
    let (first, first_handle, first_sender) = a_running_thread();
    let (second, second_handle, second_sender) = a_running_thread();
    let machine = Machine::new(first);
    machine.owns(second);
    let kept = Kept::default();
    let connection = bus.connect();
    let uid = own_uid();
    let bounds = Bounds {
        threads: Threads {
            sound_server: 1,
            compositor: 1,
        },
        ..Bounds::default()
    };
    let full = format!("the sound server of user {uid} holds 1 threads at realtime already");
    let (ended, journal) = served_within(
        &mut bus,
        connection,
        &machine,
        &kept,
        Served {
            bounds,
            ..Served::default()
        },
        |bus| {
            let mut client = bus.connect();
            let mut asked = |thread: i32| {
                answered(
                    &mut client,
                    &of_the_service(
                        "MakeThreadRealtime",
                        vec![u64::from(thread.cast_unsigned()).into(), 4_u32.into()],
                    ),
                )
            };
            assert_eq!(asked(first), Ok(Vec::new()));
            // The thread held asks again, and is granted again.
            assert_eq!(asked(first), Ok(Vec::new()));
            assert_eq!(asked(second), denied(&full));
            // Once the first has ended -- as the kernel says, a moment after
            // it left its code -- the second takes its place.
            let named = atomos_syscall::process::pidfd_open(
                Pid::from_raw(first).expect("a thread"),
                PidfdFlags::THREAD,
            )
            .expect("a pidfd");
            drop(first_sender);
            first_handle.join().expect("ended");
            let until = std::time::Instant::now() + Timeout::Answer.duration();
            while atomos_syscall::process::pidfd_ended(&named) != Ok(true) {
                assert!(std::time::Instant::now() < until, "the thread never ended");
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the thread's pidfd asked every 1 ms; the event it should wait on instead: the pidfd readable, polled with the remaining bound"
                )]
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert_eq!(asked(second), Ok(Vec::new()));
        },
    );
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(
        kept.asked(),
        [
            (first, granted(4)),
            (first, granted(4)),
            (second, granted(4))
        ]
    );
    assert_eq!(
        entries(&journal, &[USER, THREAD])
            .into_iter()
            .filter(|(name, ..)| *name == REALTIME_REFUSED.id)
            .collect::<Vec<_>>(),
        [entry(&REALTIME_REFUSED, Priority::Notice, &[&uid, &second])]
    );
    drop(second_sender);
    second_handle.join().expect("ended");
}

/// Verifies: REQ-BUS-163. Technique: boundary value analysis -- the
/// longest member the bus passes, and arguments whose signature is 200
/// long. Oracle: specification -- a refusal names what the description
/// names, and nothing the caller wrote.
#[test]
fn a_refusal_repeats_nothing_a_caller_wrote() {
    let mut bus = Bus::start("realtime");
    let machine = Machine::new(1);
    let kept = Kept::default();
    let connection = bus.connect();
    let uid = own_uid();
    let member = format!("M{}", "a".repeat(254));
    let invalid = |text: &str| {
        Err((
            "org.freedesktop.DBus.Error.InvalidArgs".to_owned(),
            text.to_owned(),
        ))
    };
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        assert_eq!(
            answered(&mut client, &of_the_service(&member, Vec::new())),
            Err((
                "org.freedesktop.DBus.Error.UnknownMethod".to_owned(),
                "the interface org.freedesktop.RealtimeKit1 has no such method".to_owned()
            ))
        );
        let many: Vec<Value> = (0..200_u32).map(Value::Uint32).collect();
        assert_eq!(
            answered(
                &mut client,
                &of_the_service("MakeThreadRealtime", many.clone())
            ),
            invalid("MakeThreadRealtime of org.freedesktop.RealtimeKit1 takes (tu)")
        );
        assert_eq!(
            answered(&mut client, &of_the_properties("Get", many)),
            invalid("Get of org.freedesktop.DBus.Properties takes (ss)")
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    // The method's call refused by the description is said, as every
    // refusal of the interface's methods is; the unknown method and the
    // property's call are no call of its methods.
    assert_eq!(
        entries(&journal, &[USER, THREAD]),
        [entry(&REALTIME_REFUSED, Priority::Notice, &[&uid])]
    );
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn nothing_is_granted_while_the_canary_cannot_be_scheduled_as_it_must_be() {
    let mut bus = Bus::start("realtime");
    let (thread, handle, sender) = a_running_thread();
    let machine = Machine::new(thread);
    let kept = Kept {
        unguarded: true,
        ..Kept::default()
    };
    let connection = bus.connect();
    let uid = own_uid();
    // Both refused: the canary's is said, whichever came first.
    let unguarded = format!(
        "no thread is granted while nothing guards against starvation: the canary could not be \
         set to nice -20: {}",
        std::io::Error::from_raw_os_error(atomos_syscall_process::Errno::ACCESS.raw_os_error())
    );
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        assert_eq!(
            answered(
                &mut client,
                &of_the_service(
                    "MakeThreadRealtime",
                    vec![u64::from(thread.cast_unsigned()).into(), 20_u32.into()]
                )
            ),
            denied(&unguarded)
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(
        entries(&journal, &[USER, THREAD]),
        [
            entry(&REALTIME_UNGUARDED, Priority::Error, &[]),
            entry(&REALTIME_REFUSED, Priority::Notice, &[&uid, &thread]),
        ]
    );
    assert_eq!(kept.asked(), Vec::new());
    drop(sender);
    handle.join().expect("ended");
}

/// How long each thread of the starving scenario runs before it blocks a
/// moment: never long enough without blocking for `RLIMIT_RTTIME`.
const RUNS: Duration = Duration::from_millis(150);

/// What the starving threads are told: to go, and to stop -- each said
/// under one lock, and heard by every thread that waits for either.
#[derive(Debug, Default)]
struct Told {
    go: AtomicBool,
    stop: AtomicBool,
    said: Mutex<()>,
    heard: Condvar,
}

impl Told {
    /// `word` -- the go or the stop -- said, and every thread that waits
    /// for one woken.
    fn say(&self, word: &AtomicBool) {
        let _said = self
            .said
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Ordering: Release -- pairs with the starving threads' Acquire loads: the flag only
        // starts or ends their run, and the lock it is set under orders the wake.
        word.store(true, Ordering::Release);
        self.heard.notify_all();
    }

    /// Waits, within [`Timeout::Start`] -- the test grants each thread
    /// first -- until the go or the stop is said.
    fn heard(&self) {
        let said = self.said.lock().expect("the word");
        let (_said, waited) = self
            .heard
            .wait_timeout_while(said, Timeout::Start.duration(), |()| {
                // Ordering: Acquire -- pairs with `say`'s Release stores of `go` and `stop`,
                // flags that only start and end the thread's run.
                !self.go.load(Ordering::Acquire) && !self.stop.load(Ordering::Acquire)
            })
            .expect("the word");
        assert!(!waited.timed_out(), "neither the go nor the stop was said");
    }
}

/// Says the stop as it is dropped, and lets the canary be heard again:
/// the threads it stops end, however the test ends.
struct Stopping<'a>(&'a Told);

impl Drop for Stopping<'_> {
    fn drop(&mut self) {
        self.0.say(&self.0.stop);
        *SILENCED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

/// `count` threads of this process, started in `scope`, that wait for
/// the go `told` says, then keep the processor `busy` as the scenario's do
/// -- each held to it, running [`RUNS`] and blocking a moment -- until its
/// stop: their numbers.
fn starving<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    count: usize,
    busy: usize,
    told: &'scope Told,
) -> Vec<i32> {
    let (numbered, numbers) = mpsc::channel();
    for _ in 0..count {
        let numbered = numbered.clone();
        scope.spawn(move || {
            let thread = atomos_syscall::thread::gettid().expect("its number");
            numbered
                .send(thread.as_raw_nonzero().get())
                .expect("told");
            told.heard();
            sched_setaffinity(thread, &[busy]).expect("held to one processor");
            // Ordering: Acquire -- pairs with the Release stores of `stop`, a flag that only ends
            // the thread's run.
            while !told.stop.load(Ordering::Acquire) {
                let ran = Instant::now();
                while ran.elapsed() < RUNS {
                    std::hint::spin_loop();
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the starving thread's duty cycle: it runs, then yields its processor a millisecond, the load the test makes"
                )]
                std::thread::sleep(Duration::from_millis(1));
            }
        });
    }
    // Each thread keeps its sender while it runs: its number, then nothing.
    numbers.iter().take(count).collect()
}

/// The canary silenced: its thread, and the moment its clock stands
/// still at.
static SILENCED: Mutex<Option<(Pid, Instant)>> = Mutex::new(None);

/// The machine's clock, but for the silenced canary's thread, whose clock
/// stands still: a canary that cheeps and is heard as of that moment, as
/// the watchdog hears one that cannot run.
fn silenceable() -> Instant {
    let silenced = *SILENCED.lock().expect("the clock");
    match silenced {
        Some((canary, at)) if atomos_syscall::thread::gettid().ok() == Some(canary) => at,
        _ => Instant::now(),
    }
}

/// Waits, within [`Timeout::Answer`], for `kept` to be asked to demote
/// `count` threads: the demotion is the service's asking it, each ask
/// looked at as it is made.
fn demoted_within(kept: &Kept, count: usize) {
    kept.asked_until(|asked| {
        asked
            .iter()
            .filter(|(_, scheduling)| *scheduling == ORDINARY)
            .count()
            >= count
    });
}

/// That `journal` says the demotion once, each of `threads` named, and
/// one refusal, of `uid`'s first thread, asked after the demotion. Either
/// may be said first: the watchdog says the demotion once it has let the
/// guard go (`canary::watch`), and the refusal may be said before.
fn said_once(journal: &Recording, threads: &[i32], uid: u32) {
    let said = journal.of(&REALTIME_STARVATION);
    assert_eq!(said.len(), 1, "{journal:?}");
    assert_eq!(said[0].priority, Priority::Warning);
    let mut named = values(said[0], &THREAD);
    named.sort_unstable();
    let mut wanted: Vec<String> = threads.iter().map(ToString::to_string).collect();
    wanted.sort_unstable();
    assert_eq!(named, wanted, "{journal:?}");
    let refused: Vec<_> = entries(journal, &[USER, THREAD])
        .into_iter()
        .filter(|(name, ..)| *name == REALTIME_REFUSED.id)
        .collect();
    assert_eq!(
        refused,
        [entry(
            &REALTIME_REFUSED,
            Priority::Notice,
            &[&uid, &threads[0]]
        )],
        "{journal:?}"
    );
}

#[test]
fn threads_granted_that_starve_the_canary_are_demoted_and_grants_refused_after() {
    // The review's scenario (2026-12-22): a person's process granted 25
    // threads at priority 20, each running 150 ms and blocking a moment,
    // so that ordinary threads get only what the kernel's throttle leaves.
    // On a machine they run above the canary, which then cannot run. A
    // test holds no CAP_SYS_NICE, and ordinary threads cannot keep a
    // sleeping thread from running -- the kernel places it first as it
    // wakes (EEVDF's lag; measured: a canary under SCHED_IDLE on the one
    // processor of the 25 waited 2.5 ms a wake on average) -- so the
    // canary's silence is stood in for at the clock it reads, from the
    // moment the 25 run. The 25 run on one processor, as they would keep
    // it; the watch is the service's own.
    let own = atomos_syscall::thread::gettid().expect("this thread");
    let allowed = sched_getaffinity(own).expect("its processors");
    let busy = *allowed.last().expect("a processor");
    let count = 25;
    let told = Told::default();
    let mut bus = Bus::start("realtime");
    let kept = Kept::default();
    let (threads, (ended, journal)) = std::thread::scope(|scope| {
        let _stopping = Stopping(&told);
        let threads = starving(scope, count, busy, &told);
        let machine = Machine::new(threads[0]);
        for thread in &threads {
            machine.owns(*thread);
        }
        let bounds = Bounds {
            calls: 100,
            threads: Threads {
                sound_server: count,
                compositor: 1,
            },
            ..Bounds::default()
        };
        let connection = bus.connect();
        let watched = Served {
            bounds,
            watch: Watch::default(),
            clock: silenceable,
            watchdog: None,
        };
        let served = served_within(&mut bus, connection, &machine, &kept, watched, |bus| {
            let mut client = bus.connect();
            let mut asked = |thread: i32| {
                answered(
                    &mut client,
                    &of_the_service(
                        "MakeThreadRealtime",
                        vec![u64::from(thread.cast_unsigned()).into(), 20_u32.into()],
                    ),
                )
            };
            for thread in &threads {
                assert_eq!(asked(*thread), Ok(Vec::new()), "{thread}");
            }
            told.say(&told.go);
            *SILENCED.lock().expect("the clock") = Some((kept.own("canary"), Instant::now()));
            demoted_within(&kept, count);
            // Refused for a while after.
            let refused = asked(threads[0]).expect_err("refused");
            assert_eq!(refused.0, "org.freedesktop.DBus.Error.AccessDenied");
            assert!(
                refused.1.starts_with("realtime scheduling is refused for ")
                    && refused.1.ends_with(&format!(
                        " s more: {UNHEARD_WORDS}, and every thread granted was demoted"
                    ))
                    && UNHEARD_WORDS == "the canary went unheard",
                "{refused:?}"
            );
            told.say(&told.stop);
        });
        (threads, served)
    });
    assert!(ended.is_ok(), "{ended:?}");
    // Each granted, then each demoted, and nothing more.
    let asked = kept.asked();
    let granted_each: Vec<_> = threads
        .iter()
        .map(|thread| (*thread, granted(20)))
        .collect();
    assert_eq!(asked[..count], granted_each[..]);
    let mut demoted: Vec<i32> = asked[count..]
        .iter()
        .map(|(thread, scheduling)| {
            assert_eq!(*scheduling, ORDINARY);
            *thread
        })
        .collect();
    demoted.sort_unstable();
    let mut each = threads.clone();
    each.sort_unstable();
    assert_eq!(demoted, each);
    said_once(&journal, &threads, own_uid());
}

/// Where the canary and the watchdog of
/// [`the_canary_and_its_watchdog_wake_only_while_a_thread_is_held`] tell
/// each time they read the clock, and what it said.
static WOKEN: Mutex<Option<mpsc::Sender<(&'static str, Instant)>>> = Mutex::new(None);

/// The machine's clock, telling [`WOKEN`] the name of the canary's or the
/// watchdog's thread each time it reads it, with the instant it read: the
/// canary reads it once a cheep, the watchdog once a look -- before it
/// asks whether a thread is held -- and once as it comes on duty, and
/// neither at any other time.
fn telling_wakes() -> Instant {
    let now = Instant::now();
    let reader = match std::thread::current().name() {
        Some("canary") => Some("canary"),
        Some("watchdog") => Some("watchdog"),
        _ => None,
    };
    if let Some(reader) = reader
        && let Some(told) = WOKEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
    {
        let _ = told.send((reader, now));
    }
    now
}

/// How often `thread` of this process was taken off its processor, as the
/// kernel counts it in `/proc/self/task/<thread>/status`: each time it
/// waited by its own call, and each time it was made to. A thread that
/// waits and is never woken adds to neither.
fn switches(thread: Pid) -> u64 {
    let path = format!("/proc/self/task/{}/status", thread.as_raw_nonzero());
    let status = std::fs::read_to_string(&path).expect("the thread's status");
    ["voluntary_ctxt_switches:", "nonvoluntary_ctxt_switches:"]
        .iter()
        .map(|field| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(field))
                .and_then(|count| count.trim().parse::<u64>().ok())
                .unwrap_or_else(|| panic!("{field} in {path}: {status}"))
        })
        .sum()
}

/// `futex(2)`, as x86-64 numbers it -- the one architecture atomos builds
/// for (§5).
const FUTEX: &str = "202";

/// The call `thread` of this process is in, as the kernel lists it in
/// `/proc/self/task/<thread>/syscall`: the call's number, then its six
/// arguments, of a thread that sleeps in it; `running` of one that runs or
/// waits to run.
fn system_call(thread: Pid) -> String {
    std::fs::read_to_string(format!(
        "/proc/self/task/{}/syscall",
        thread.as_raw_nonzero()
    ))
    .expect("the thread's system call")
}

/// Waits, within [`Timeout::Answer`], until the kernel lists each of
/// `threads` of this process asleep in `futex(2)` with no timeout, all at
/// one moment, each on a word of its own ([`system_call`]: the word the
/// first argument, the timeout the fourth): the conditions the canary and
/// its watchdog wait on off duty, which no timer ends, and which they share
/// no more than a lock. A wait with a span passes its time there. Each
/// thread is read twice, its [`switches`] counted before the first reading
/// and after the second: the same call and the same count say it slept
/// from the one to the other, and so through the moment between the two
/// rounds, when all slept at once. A wait for a lock is none of these at
/// one moment: while this thread asks, nobody but the two takes the locks
/// they take beside their conditions (each its bell's, the watchdog the
/// guard's, both [`WOKEN`]'s), so that where one waits for a lock, the
/// other holds it, and holding it waits for nothing. Asked again as soon
/// as this thread has yielded its processor.
fn waiting_with_no_timer(threads: &[Pid]) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let first: Vec<(u64, String)> = threads
            .iter()
            .map(|thread| (switches(*thread), system_call(*thread)))
            .collect();
        let second: Vec<(String, u64)> = threads
            .iter()
            .map(|thread| (system_call(*thread), switches(*thread)))
            .collect();
        let words: Vec<Option<&str>> = first
            .iter()
            .zip(&second)
            .map(|((before, said), (again, after))| {
                let fields: Vec<&str> = said.split_whitespace().collect();
                (said == again
                    && before == after
                    && fields.first() == Some(&FUTEX)
                    && fields.get(4) == Some(&"0x0"))
                .then(|| fields.get(1).copied())
                .flatten()
            })
            .collect();
        let distinct: std::collections::BTreeSet<&str> = words.iter().flatten().copied().collect();
        if words.iter().all(Option::is_some) && distinct.len() == threads.len() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "never waiting with no timer: {first:?}, then {second:?}"
        );
        std::thread::yield_now();
    }
}

#[test]
fn the_canary_and_its_watchdog_wake_only_while_a_thread_is_held() {
    // The idle record of 2026-12-24 (atomos-a.jsonl, line 1): the grant
    // woke 4796 times in 600 s, 8 a second, with nobody at the machine.
    // Its canary and watchdog are started with it, and then wait: no
    // wakeup without a thread held, as the kernel counts; a holder comes
    // and the canary cheeps and the watchdog looks; the holder killed, and
    // both wait again.
    let mut bus = Bus::start("realtime");
    let mut holder = atomos_testkit::run::orphanless("sleep")
        .arg("infinity")
        .stdin(std::process::Stdio::null())
        .spawn()
        .expect("the holder starts");
    let held = i32::try_from(holder.id()).expect("a process number");
    // The holder's one thread, standing as one of this process's own.
    let machine = Machine::new(held);
    let kept = Kept::default();
    let (told, woken) = mpsc::channel();
    *WOKEN.lock().expect("the wakes") = Some(told);
    let connection = bus.connect();
    let telling = Served {
        clock: telling_wakes,
        ..Served::default()
    };
    let (ended, journal) = served_within(&mut bus, connection, &machine, &kept, telling, |bus| {
        let (canary, watchdog) = (kept.own("canary"), kept.own("watchdog"));
        let counted = || (switches(canary), switches(watchdog));
        // Nothing held: both wait with no timer, each on a word of its
        // own, neither has read the clock since the start, and neither is
        // woken in 60 s.
        waiting_with_no_timer(&[canary, watchdog]);
        assert_eq!(woken.try_recv(), Err(mpsc::TryRecvError::Empty));
        let resting = counted();
        assert_eq!(
            woken.recv_timeout(Duration::from_secs(60)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        assert_eq!(counted(), resting);
        // A holder comes: the canary cheeps as it comes on duty, and the
        // watchdog reads the clock then and looks. Each read it twice has
        // waited between; and the duty outlasts the watchdog's looks: it
        // reads the clock at a second look, and the canary cheeps after.
        let mut client = bus.connect();
        assert_eq!(
            answered(
                &mut client,
                &of_the_service(
                    "MakeThreadRealtime",
                    vec![u64::from(held.cast_unsigned()).into(), 20_u32.into()]
                )
            ),
            Ok(Vec::new())
        );
        let (mut cheeped, mut read) = (Vec::new(), Vec::new());
        let kept_on = |cheeped: &[Instant], read: &[Instant]| {
            read.get(2).is_some_and(|second_look| {
                cheeped.len() >= 2 && cheeped.last().is_some_and(|last| last > second_look)
            })
        };
        let until = Instant::now() + Timeout::Answer.duration();
        while !kept_on(&cheeped, &read) {
            match woken.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(("canary", at)) => cheeped.push(at),
                Ok((_, at)) => read.push(at),
                Err(never) => panic!(
                    "on duty, the canary cheeped at {cheeped:?}, the watchdog read the clock at \
                     {read:?}: {}",
                    atomos_error::said(&never)
                ),
            }
        }
        let watching = counted();
        assert!(
            watching.0 > resting.0 && watching.1 > resting.1,
            "{resting:?} then {watching:?}"
        );
        // The holder killed: its pidfd says it ended, the watchdog's first
        // look that finds it so takes both off duty, and both wait with no
        // timer again; neither is woken in the four cheeps' time after. A
        // look reads the clock before it asks the pidfd, so the look that
        // ends the duty may have read it before the reap -- even be one
        // counted above -- and every look that reads it after the reap
        // finds the holder ended: the watchdog reads it once at most after
        // the reap.
        holder.kill().expect("killed");
        holder.wait().expect("reaped");
        let reaped = Instant::now();
        waiting_with_no_timer(&[canary, watchdog]);
        let looked: Vec<Instant> = woken
            .try_iter()
            .filter_map(|(reader, at)| (reader == "watchdog" && at > reaped).then_some(at))
            .collect();
        assert!(looked.len() <= 1, "{reaped:?}, then looks at {looked:?}");
        let rested = counted();
        assert_eq!(
            woken.recv_timeout(CHEEP * 4),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        assert_eq!(counted(), rested);
    });
    *WOKEN.lock().expect("the wakes") = None;
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), [(held, granted(20))]);
    let fields = [USER, THREAD, PROCESS, PRIORITY, ASKER];
    assert_eq!(
        entries(&journal, &fields),
        [entry(
            &REALTIME_GRANTED,
            Priority::Info,
            &[&own_uid(), &held, &std::process::id(), &20, &"sound-server"]
        )]
    );
}
