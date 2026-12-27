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
use atomos_dbus::message::{Flags, Message};
use atomos_dbus::value::Value;
use atomos_peer::{Roots, group_of};
use atomos_realtime::caller::SOUND_SERVER;
use atomos_realtime::canary::Watch;
use atomos_realtime::grant::{ORDINARY, granted};
use atomos_realtime::held::Threads;
use atomos_realtime::service::{self, Bounds, INTERFACE, NAME, PATH, Settings};
use atomos_syscall::process::{PidfdFlags, sched_getaffinity, sched_setaffinity};
use atomos_syscall_process::process::Pid;
use atomos_testkit::dbus_daemon::DbusDaemon;
use atomos_testkit::peers::{own_uid, written};
use atomos_testkit::timeout::Timeout;

<<<<<<< 0f483eae02
use common::{Bus, Kept, PATIENCE, a_thread, answered, call, waited_out};
||||||| 9cf6fc58702b
use common::{Bus, Kept, PATIENCE, a_thread, answered, call};
=======
use common::{Kept, PATIENCE, a_thread, answered, call};
>>>>>>> caa90019f4

/// The person at seat0's screen.
const SEATED: &str = "STATE=active\nSEATS=seat0\nACTIVE_SEATS=seat0\n";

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
            &[&group_of(uid, &SOUND_SERVER)],
            Some("active"),
        );
        std::fs::write(written.users.join(uid.to_string()), SEATED).expect("the person");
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
        std::fs::write(
            self.roots.sessions.join("c1"),
            format!(
                "UID={uid}\nACTIVE=1\nSTATE=active\nCLASS=user\nSCOPE=session-c1.scope\n\
                 SEAT=seat0\nSERVICE=atomos-desktop\nLEADER={pid}\n"
            ),
        )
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
}

impl Default for Served {
    /// The service's bounds, the canary [`unwatched`], the machine's clock.
    fn default() -> Self {
        Self {
            bounds: Bounds::default(),
            watch: unwatched(),
            clock: Instant::now,
        }
    }
}

/// The service served on `bus` over `connection` for as long as `driven`
/// drives it -- the bus stopped afterwards -- with `roots` and `proc` the
/// machine and `kept` the scheduler: what it said, and how it ended.
fn served(
    bus: &mut DbusDaemon,
    connection: Connection,
    machine: &Machine,
    kept: &Kept,
    driven: impl FnOnce(&mut DbusDaemon),
) -> (Result<(), service::Error>, String) {
    served_within(bus, connection, machine, kept, Served::default(), driven)
}

/// [`served`] as `served` says. Should `driven` fail, the bus is stopped
/// all the same, so that the service ends and the failure is told.
fn served_within(
    bus: &mut DbusDaemon,
    connection: Connection,
    machine: &Machine,
    kept: &Kept,
    served: Served,
    driven: impl FnOnce(&mut DbusDaemon),
) -> (Result<(), service::Error>, String) {
    std::thread::scope(|scope| {
        let (ready, readied) = mpsc::channel();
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
            let mut journal = Vec::new();
            let ended = service::serve(&mut connection, &settings, &mut journal, || {
                let _ = ready.send(());
            });
            (ended, String::from_utf8(journal).expect("text"))
        });
        // Its name is its own before it is asked anything.
        let _ = atomos_testkit::waited::received(&readied, Timeout::Start);
        let drove = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| driven(bus)));
        bus.stop();
        let ended = serving.join().expect("the service's thread");
        if let Err(failure) = drove {
            std::panic::resume_unwind(failure);
        }
        ended
    })
}

/// A call of the service's interface.
fn of_the_service(member: &str, body: Vec<Value>) -> Message {
    call(NAME, PATH, INTERFACE, member, body)
}

/// A call of `Properties`'.
fn of_the_properties(member: &str, body: Vec<Value>) -> Message {
    call(NAME, PATH, "org.freedesktop.DBus.Properties", member, body)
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
    let mut bus = DbusDaemon::session("realtime");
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
                    &of_the_properties("Get", vec![INTERFACE.into(), name.into()])
                ),
                Ok(vec![Value::Variant(Box::new(value))]),
                "{name}"
            );
        }
        let all = answered(
            &mut client,
            &of_the_properties("GetAll", vec![INTERFACE.into()]),
        )
        .expect("every property");
        let all = all.first().and_then(Value::array).expect("a dictionary");
        assert_eq!(all.items().len(), 3);
        assert_eq!(
            all.entry("RTTimeUSecMax").and_then(Value::variant),
            Some(&Value::Int64(200_000))
        );
        // Another interface's: none.
        let none = answered(
            &mut client,
            &of_the_properties("GetAll", vec!["org.example.Other".into()]),
        )
        .expect("none");
        assert_eq!(
            none.first()
                .and_then(Value::array)
                .map(|all| all.items().len()),
            Some(0)
        );
        let unknown = |name: &str, text: &str| {
            Err((
                format!("org.freedesktop.DBus.Error.{name}"),
                text.to_owned(),
            ))
        };
        assert_eq!(
            answered(
                &mut client,
                &of_the_properties("Get", vec![INTERFACE.into(), "Users".into()])
            ),
            unknown(
                "UnknownProperty",
                "there is no property \"Users\" of \"org.freedesktop.RealtimeKit1\" here"
            )
        );
        assert_eq!(
            answered(
                &mut client,
                &of_the_properties("Get", vec![INTERFACE.into()])
            ),
            unknown("InvalidArgs", "the call's arguments are \"(s)\", not (ss)")
        );
        assert_eq!(
            answered(
                &mut client,
                &of_the_properties(
                    "Set",
                    vec![
                        INTERFACE.into(),
                        "MinNiceLevel".into(),
                        Value::Variant(Box::new(Value::Int32(-15)))
                    ]
                )
            ),
            unknown(
                "PropertyReadOnly",
                "the service's properties are read alone"
            )
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(journal, "");
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn the_service_says_itself_and_answers_nothing_but_its_methods() {
    let mut bus = DbusDaemon::session("realtime");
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
            &call(
                NAME,
                PATH,
                "org.freedesktop.DBus.Introspectable",
                "Introspect",
                Vec::new(),
            ),
        )
        .expect("described");
        let described = described.first().and_then(Value::string).expect("a text");
        assert!(described.starts_with("<node>"), "{described}");
        assert!(
            described.contains("<method name=\"MakeThreadRealtimeWithPID\">"),
            "{described}"
        );
        assert_eq!(
            answered(
                &mut client,
                &call(NAME, "/", "org.freedesktop.DBus.Peer", "Ping", Vec::new())
            ),
            Ok(Vec::new())
        );
        assert_eq!(
            answered(&mut client, &of_the_service("ResetAll", Vec::new())),
            unknown("UnknownMethod", "there is no method \"ResetAll\" here")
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
        journal,
        format!(
            "<5>atomos-realtime: refused user {}: a raised nice level is not granted: realtime \
             scheduling alone is\n",
            own_uid()
        )
    );
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn the_sound_server_s_thread_is_granted_and_said() {
    let mut bus = DbusDaemon::session("realtime");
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
    assert_eq!(
        journal,
        format!(
            "<6>atomos-realtime: granted SCHED_RR at priority 20 to thread {thread} of process \
             {pid}, the sound server of user {uid}\n\
             <6>atomos-realtime: granted SCHED_RR at priority 1 to thread {thread} of process \
             {pid}, the sound server of user {uid}\n"
        )
    );
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn a_call_not_granted_is_refused_and_said() {
    let mut bus = DbusDaemon::session("realtime");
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
        assert_eq!(
            asked(vec![numbered.into(), 5_i32.into()]),
            Err((
                "org.freedesktop.DBus.Error.InvalidArgs".to_owned(),
                "the call's arguments are \"(ti)\", not (tu) or (ttu)".to_owned()
            ))
        );
        // The person no longer at the screen.
        std::fs::write(&person, "STATE=active\nACTIVE_SEATS=\n").expect("written");
        assert_eq!(
            asked(vec![numbered.into(), 5_u32.into()]),
            denied(&format!("user {uid} is at no seat's screen"))
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), Vec::new());
    let refused = |thread: u64, why: &str| {
        format!(
            "<5>atomos-realtime: refused realtime scheduling to thread {thread} of user {uid}: \
             {why}\n"
        )
    };
    let expected = [
        refused(numbered, "priority 21 is outside 1 to 20"),
        refused(0, "0 is no thread's number"),
        refused(
            numbered,
            &format!("the call names process 1, not the caller's own, {pid}"),
        ),
        format!(
            "<5>atomos-realtime: refused realtime scheduling to user {uid}: the call's arguments \
             are \"(ti)\", not (tu) or (ttu)\n"
        ),
        refused(numbered, &format!("user {uid} is at no seat's screen")),
    ]
    .concat();
    assert_eq!(journal, expected);
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn a_user_asking_past_the_limit_is_refused_and_said_once() {
    let mut bus = DbusDaemon::session("realtime");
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
    let said: Vec<&str> = journal
        .lines()
        .filter(|line| line.contains("until the window ends"))
        .collect();
    assert_eq!(
        said,
        [format!(
            "<5>atomos-realtime: refused realtime scheduling until the window ends: {past}"
        )]
    );
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn callers_gone_before_they_are_asked_about_are_refused_and_said_within_the_bound() {
    // The calls wait on the service's connection before the service runs:
    // their callers have left the bus by then, and the bus can say nothing
    // of them. One is said; past the bound of one call, that they are no
    // longer said; and nothing more.
    let mut bus = DbusDaemon::session("realtime");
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
        // Gone, as the bus says, before the service reads the call.
        let mut asking = bus.connect();
        assert!(
            asking
                .until_name_owner(&left, None, PATIENCE)
                .expect("asked"),
            "{left} never left"
        );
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
                answered(
                    &mut client,
                    &call(NAME, PATH, "org.freedesktop.DBus.Peer", "Ping", Vec::new())
                ),
                Ok(Vec::new())
            );
        },
    );
    assert!(ended.is_ok(), "{ended:?}");
    let said: Vec<&str> = journal.lines().collect();
    assert_eq!(said.len(), 2, "{journal}");
    assert!(
        said[0].starts_with("<5>atomos-realtime: refused a caller the bus could not tell: "),
        "{journal}"
    );
    assert_eq!(
        said[1],
        "<5>atomos-realtime: refused callers the bus could not tell more than 1 times within 20 \
         s: not said again until the window ends"
    );
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn a_second_service_finds_the_name_taken_and_a_signal_is_passed_over() {
    let mut bus = DbusDaemon::session("realtime");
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
        let mut journal = Vec::new();
        let taken = service::serve(&mut second, &settings, &mut journal, || {
            panic!("a second service is never ready")
        });
        assert_eq!(
            taken.map_err(|error| atomos_error::said(&error)),
            Err("org.freedesktop.RealtimeKit1 is owned by another process".to_owned())
        );
        // A signal sent to the service, and a call after it answered.
        let mut client = bus.connect();
        let signal = Message::signal("/org/example", "org.example.Said", "Said")
            .and_then(|signal| signal.with_destination(&service))
            .expect("a signal");
        client.send(&signal, PATIENCE).expect("sent");
        assert_eq!(
            answered(
                &mut client,
                &call(NAME, PATH, "org.freedesktop.DBus.Peer", "Ping", Vec::new())
            ),
            Ok(Vec::new())
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(journal, "");
}

#[test]
fn the_system_bus_lets_the_policy_s_account_own_the_name_and_anybody_call_it() {
    let machine = Machine::new(1);
    let kept = Kept::default();
    // As the system bus has it, without the policy: the name is nobody's
    // to own, and the service ends refused.
    let mut refusing = DbusDaemon::system("realtime", None);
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
    assert_eq!(journal, "");
    // With the policy the image carries, its account the test's own: the
    // name is the service's, and a caller is answered.
    let mut bus = DbusDaemon::system("realtime", Some(&service::policy(&own_uid().to_string())));
    let connection = bus.connect();
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        assert_eq!(
            answered(
                &mut client,
                &of_the_properties("Get", vec![INTERFACE.into(), "MaxRealtimePriority".into()])
            ),
            Ok(vec![Value::Variant(Box::new(Value::Int32(20)))])
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(journal, "");
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn the_compositor_is_granted_its_kms_thread_s_priority_and_no_more() {
    let mut bus = DbusDaemon::session("realtime");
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
        journal,
        format!(
            "<5>atomos-realtime: refused realtime scheduling to thread {thread} of user {uid}: \
             the compositor of session c1 is granted priority 1 at most, not 2\n\
             <6>atomos-realtime: granted SCHED_RR at priority 1 to thread {thread} of process \
             {pid}, the compositor of session c1 of user {uid}\n"
        )
    );
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn a_user_holding_the_most_threads_is_refused_another_until_one_ends() {
    let mut bus = DbusDaemon::session("realtime");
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
            waited_out(&named);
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
    assert!(
        journal.contains(&format!(
            "<5>atomos-realtime: refused realtime scheduling to thread {second} of user {uid}: \
             {full}\n"
        )),
        "{journal}"
    );
    drop(second_sender);
    second_handle.join().expect("ended");
}

#[test]
fn what_an_error_repeats_of_a_call_is_cut_to_its_first_characters() {
    // The longest member the bus passes, 255 characters, and arguments
    // whose signature is 200 long: an error repeats 64 characters of
    // either, quoted, and no more.
    let mut bus = DbusDaemon::session("realtime");
    let machine = Machine::new(1);
    let kept = Kept::default();
    let connection = bus.connect();
    let uid = own_uid();
    let member = format!("M{}", "a".repeat(254));
    let cut = format!("\"({}\"", "u".repeat(63));
    let invalid = |text: String| Err(("org.freedesktop.DBus.Error.InvalidArgs".to_owned(), text));
    let (ended, journal) = served(&mut bus, connection, &machine, &kept, |bus| {
        let mut client = bus.connect();
        assert_eq!(
            answered(&mut client, &of_the_service(&member, Vec::new())),
            Err((
                "org.freedesktop.DBus.Error.UnknownMethod".to_owned(),
                format!("there is no method \"M{}\" here", "a".repeat(63))
            ))
        );
        let many: Vec<Value> = (0..200_u32).map(Value::Uint32).collect();
        assert_eq!(
            answered(
                &mut client,
                &of_the_service("MakeThreadRealtime", many.clone())
            ),
            invalid(format!("the call's arguments are {cut}, not (tu) or (ttu)"))
        );
        assert_eq!(
            answered(&mut client, &of_the_properties("Get", many)),
            invalid(format!("the call's arguments are {cut}, not (ss)"))
        );
    });
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(
        journal,
        format!(
            "<5>atomos-realtime: refused realtime scheduling to user {uid}: the call's arguments \
             are {cut}, not (tu) or (ttu)\n"
        )
    );
    assert_eq!(kept.asked(), Vec::new());
}

#[test]
fn nothing_is_granted_while_the_canary_cannot_be_scheduled_as_it_must_be() {
    let mut bus = DbusDaemon::session("realtime");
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
        journal,
        format!(
            "<3>atomos-realtime: {unguarded}\n<5>atomos-realtime: refused realtime scheduling to \
             thread {thread} of user {uid}: {unguarded}\n"
        )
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
        // Ordering: Release -- pairs with the Acquire loads of the waiting thread; the flags
        // publish no data, and the lock the word is told under orders the rest.
        word.store(true, Ordering::Release);
        self.heard.notify_all();
    }

    /// Waits, within [`Timeout::Start`] -- the test grants each thread
    /// first -- until the go or the stop is said.
    fn heard(&self) {
        let said = self.said.lock().expect("the word");
        let (_said, waited) =
            atomos_testkit::waited::notified(&self.heard, said, Timeout::Start, |()| {
                // Ordering: Acquire -- pairs with the Release stores of `go` and `stop`; the
                // flags publish no data, the thread reading nothing the test wrote.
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
        // Ordering: Release -- pairs with the Acquire loads of `stop` in `starving`; the
        // flag publishes no data, the threads only ending on it.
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
            // Ordering: Acquire -- pairs with the Release stores of `stop`; the flag
            // publishes no data, the thread only ending on it.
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

/// That `journal` says the demotion once, each of `threads` of `uid`
/// named, and after the grants the refusal that followed it. The two come
/// in either order: the watchdog says the demotion on its own thread once
/// it has let go of the guard grants are decided under, for it never waits
/// on the journal while it holds the guard, and the service's thread may
/// say a refusal in between.
fn said_once(journal: &str, threads: &[i32], uid: u32) {
    let said: Vec<&str> = journal
        .lines()
        .filter(|line| line.starts_with("<4>"))
        .collect();
    assert_eq!(said.len(), 1, "{journal}");
    assert!(
        said[0].starts_with("<4>atomos-realtime: the canary went unheard for ")
            && said[0].ends_with("; realtime scheduling is refused for 300 s"),
        "{journal}"
    );
    for thread in threads {
        assert!(
            said[0].contains(&format!("thread {thread} of user {uid}")),
            "{thread}: {journal}"
        );
    }
    let after_the_grants: Vec<&str> = journal
        .lines()
        .skip_while(|line| line.starts_with("<6>"))
        .collect();
    assert_eq!(after_the_grants.len(), 2, "{journal}");
    let refusal = format!(
        "<5>atomos-realtime: refused realtime scheduling to thread {} of user {uid}: realtime \
         scheduling is refused for ",
        threads[0]
    );
    assert!(
        after_the_grants
            .iter()
            .any(|line| line.starts_with(&refusal)),
        "{journal}"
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
<<<<<<< 0f483eae02
    let told = Told::default();
    let mut bus = Bus::start();
||||||| 9cf6fc58702b
    let (go, stop) = (AtomicBool::new(false), AtomicBool::new(false));
    let mut bus = Bus::start();
=======
    let (go, stop) = (AtomicBool::new(false), AtomicBool::new(false));
    let mut bus = DbusDaemon::session("realtime");
>>>>>>> caa90019f4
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
            // Ordering: Release -- pairs with the Acquire load of `go` in `starving`; the
            // flag publishes no data, the threads reading nothing the test wrote.
            told.say(&told.go);
            *SILENCED.lock().expect("the clock") = Some((kept.own("canary"), Instant::now()));
            demoted_within(&kept, count);
            // Refused for a while after.
            let refused = asked(threads[0]).expect_err("refused");
            assert_eq!(refused.0, "org.freedesktop.DBus.Error.AccessDenied");
            assert!(
                refused.1.starts_with("realtime scheduling is refused for ")
                    && refused.1.ends_with(
                        " s more: the canary went unheard, and every thread granted was demoted"
                    ),
                "{refused:?}"
            );
            // Ordering: Release -- pairs with the Acquire loads of `stop` in `starving`; the
            // flag publishes no data, the threads only ending on it.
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
/// each time they read the clock.
static WOKEN: Mutex<Option<mpsc::Sender<&'static str>>> = Mutex::new(None);

/// The machine's clock, telling [`WOKEN`] the name of the canary's or the
/// watchdog's thread each time it reads it: the canary reads it once a
/// cheep, the watchdog once a look and once as it comes on duty, and
/// neither at any other time.
fn telling_wakes() -> Instant {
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
        let _ = told.send(reader);
    }
    Instant::now()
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

/// Waits, within [`Timeout::Answer`], until the kernel lists each of
/// `threads` of this process blocked in `futex(2)` with no timeout, each on
/// a word of its own (`/proc/self/task/<tid>/syscall`: the call's number,
/// then its six arguments -- the word first, the timeout fourth): the
/// conditions the canary and its watchdog wait on off duty, which no timer
/// ends, and which they share no more than a lock. A wait with a span
/// passes its time there; a wait for a lock is none of these, as nothing
/// else takes either thread's lock while nothing is held. Asked again as
/// soon as this thread has yielded its processor.
fn waiting_with_no_timer(threads: &[Pid]) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let said: Vec<String> = threads
            .iter()
            .map(|thread| {
                std::fs::read_to_string(format!(
                    "/proc/self/task/{}/syscall",
                    thread.as_raw_nonzero()
                ))
                .expect("the thread's system call")
            })
            .collect();
        let words: Vec<Option<&str>> = said
            .iter()
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.first() == Some(&FUTEX) && fields.get(4) == Some(&"0x0"))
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
            "never waiting with no timer: {said:?}"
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
    let mut bus = DbusDaemon::session("realtime");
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
        // woken within a start's timeout (60 s).
        waiting_with_no_timer(&[canary, watchdog]);
        assert_eq!(woken.try_recv(), Err(mpsc::TryRecvError::Empty));
        let resting = counted();
        assert_eq!(
            atomos_testkit::waited::received(&woken, Timeout::Start),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        assert_eq!(counted(), resting);
        // A holder comes: the canary cheeps as it comes on duty, and the
        // watchdog looks. Each read the clock twice has waited between.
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
        let mut read = (0, 0);
        while read.0 < 2 || read.1 < 2 {
            match atomos_testkit::waited::received(&woken, Timeout::Answer) {
                Ok("canary") => read.0 += 1,
                Ok(_) => read.1 += 1,
                Err(never) => panic!(
                    "on duty, {read:?} reads of the clock: {}",
                    atomos_error::said(&never)
                ),
            }
        }
        let watching = counted();
        assert!(
            watching.0 > resting.0 && watching.1 > resting.1,
            "{resting:?} then {watching:?}"
        );
        // The holder killed: its pidfd says it ended, the watchdog's next
        // look takes both off duty, and both wait with no timer again;
        // neither is woken within an answer's timeout after, the time of
        // many cheeps.
        holder.kill().expect("killed");
        atomos_testkit::run::reaped(&mut holder, Timeout::Answer).expect("reaped");
        waiting_with_no_timer(&[canary, watchdog]);
        let read_before: Vec<&str> = woken.try_iter().collect();
        assert!(read_before.contains(&"watchdog"), "{read_before:?}");
        let rested = counted();
        assert_eq!(
            atomos_testkit::waited::received(&woken, Timeout::Answer),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        assert_eq!(counted(), rested);
    });
    *WOKEN.lock().expect("the wakes") = None;
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(kept.asked(), [(held, granted(20))]);
    assert_eq!(
        journal,
        format!(
            "<6>atomos-realtime: granted SCHED_RR at priority 20 to thread {held} of process {}, \
             the sound server of user {}\n",
            std::process::id(),
            own_uid()
        )
    );
}
