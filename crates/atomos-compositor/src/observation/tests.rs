// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Requirement: the compositor's observation (the session road,
//! D-20261227-1526-4; roadmap M22.709): every change of what the session
//! shows told once and in order, read-only, to admitted observers alone,
//! every queue bounded. Technique: state transitions of the session told
//! as events; the service end to end over real sockets with a client of
//! atomos's own; error guessing of what an observer may send. Oracle: the
//! interface's one definition, read back by its reader.

use std::io::Write as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use atomos_compositor_interface::observation::{
    self as wire, Acknowledgement, Area, Event, Focus, MONOTONIC, Overview, Presentation, Shown,
    Window,
};
use atomos_event_loop::EventLoop;
use atomos_journal::Said;
use atomos_journal::message::compositor::{
    COMPOSITOR_OBSERVER_GIVEN_UP, COMPOSITOR_OBSERVER_GONE, COMPOSITOR_OBSERVER_REFUSED,
};
use atomos_journal::message::journal::CONNECTION_NOT_ACCEPTED;
use atomos_json::{Map, Value};
use atomos_peer::Refusal;
use atomos_serving::accepting::{Accepted, Listener as _};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;

use super::admission::Agent;
use super::{OBSERVERS_MOST, Observation, QUEUED_MOST, Seen, Unbound};

/// A window of `app` numbered `number`, at `x` on `Virtual-1`.
fn window(number: u32, app: &str, x: i32) -> Window {
    Window {
        number,
        app: Some(app.to_owned()),
        unit: Some(format!("app-{app}.service")),
        shown: vec![Shown {
            output: "Virtual-1".to_owned(),
            area: Area {
                x,
                y: 32,
                width: 640,
                height: 480,
            },
        }],
    }
}

/// The session with `windows`, unlocked, the overview shut, idle.
fn seen(windows: &[Window]) -> Seen {
    Seen {
        windows: windows
            .iter()
            .map(|window| (window.number, window.clone()))
            .collect(),
        idle: true,
        ..Seen::default()
    }
}

#[test]
fn the_whole_session_is_told_first_and_then_each_change_in_order() {
    let calculator = window(1, "de.ts13.atomos.Calculator", 0);
    let files = window(2, "de.ts13.atomos.Files", 100);
    let before = seen(&[calculator.clone(), files.clone()]);
    assert_eq!(
        before.told_whole(),
        [
            Event::Mapped(calculator.clone()),
            Event::Mapped(files.clone()),
            Event::Focus(Focus::Nothing),
            Event::Locked(false),
            Event::Overview(Overview {
                open: false,
                search_focused: false
            }),
            Event::Idle(true),
        ]
    );
    assert_eq!(Seen::default().told_whole().len(), 4);
    // Nothing changed: nothing told.
    assert_eq!(before.changes_from(&before), []);
    // Files gone, the calculator moved, a text editor come, a configure
    // acknowledged, the session locked, the overview opened with its search
    // focused, the focus moved and the compositor busy: each told, in the
    // order the interface gives.
    let moved = window(1, "de.ts13.atomos.Calculator", 50);
    let editor = window(3, "de.ts13.atomos.TextEditor", 0);
    let acknowledged = Acknowledgement {
        number: 1,
        serial: 9,
        width: 640,
        height: 480,
    };
    let overview = Overview {
        open: true,
        search_focused: true,
    };
    let after = Seen {
        windows: [(1, moved.clone()), (3, editor.clone())].into(),
        acknowledged: [(1, acknowledged)].into(),
        focus: Focus::Part("overview".to_owned()),
        locked: true,
        overview,
        idle: false,
    };
    assert_eq!(
        after.changes_from(&before),
        [
            Event::Unmapped(2),
            Event::Locked(true),
            Event::Overview(overview),
            Event::Placed(moved),
            Event::Mapped(editor),
            Event::Acknowledged(acknowledged),
            Event::Focus(Focus::Part("overview".to_owned())),
            Event::Idle(false),
        ]
    );
    // The same configure acknowledged again is no change; another is.
    let again = Seen {
        acknowledged: [(
            1,
            Acknowledgement {
                serial: 10,
                ..acknowledged
            },
        )]
        .into(),
        ..after.clone()
    };
    assert_eq!(after.changes_from(&after), []);
    assert_eq!(
        again.changes_from(&after),
        [Event::Acknowledged(Acknowledgement {
            serial: 10,
            ..acknowledged
        })]
    );
}

/// An observation served to `agent` in `directory`.
fn listening(directory: &Path) -> Observation {
    Observation::listen(directory, agent()).expect("listening")
}

/// Every connection waiting at `observation`'s socket taken, as its loop's
/// accepting hands each on ([`Observation::accepting`]), and judged by
/// `judged`: the numbers of those served, and the lines of those refused.
fn accept(
    observation: &mut Observation,
    judged: impl Fn(&UnixStream) -> Result<u32, Refusal>,
) -> (Vec<u64>, Vec<Said>) {
    let mut served = Vec::new();
    let mut said = Vec::new();
    while let Ok(Some(stream)) = observation.listener.accept_stream() {
        match observation.admit(stream, &judged) {
            Ok(number) => served.push(number),
            Err(line) => said.push(line),
        }
    }
    (served, said)
}

/// The agent the tests name.
fn agent() -> Agent {
    Agent {
        slice: "atomos-test.slice".to_owned(),
        unit: "atomos-testd.service".to_owned(),
    }
}

/// A client connected to `observation`, admitted as process 42; its
/// number with the observation.
fn admitted(observation: &mut Observation) -> (Client, u64) {
    let (client, _, number) = admitted_raw(observation);
    (client, number)
}

/// [`admitted`], with a second handle of the client's socket to write on
/// as though the client wrote.
fn admitted_raw(observation: &mut Observation) -> (Client, UnixStream, u64) {
    let stream = UnixStream::connect(observation.path()).expect("connected");
    let raw = stream.try_clone().expect("cloned");
    let (served, said) = accept(observation, |_| Ok(42));
    assert_eq!(said, []);
    let [number] = served[..] else {
        panic!("not one served: {served:?}");
    };
    assert!(observation.serves(number));
    (Client::over(stream, wire::LIMIT), raw, number)
}

/// `Observe` asked by `client`, with `more`, and read by the observation.
fn observe(client: &mut Client, observation: &mut Observation, number: u64) {
    let mut call = Call::new(wire::OBSERVE, Map::new());
    call.more = true;
    client
        .send(&call, Vec::new(), Timeout::Answer.duration())
        .expect("sent");
    assert_eq!(observation.read(number), None);
}

/// The next `count` events `client` is told.
fn told(client: &mut Client, count: usize) -> Vec<Event> {
    (0..count)
        .map(|_| {
            let answer = client
                .receive(Timeout::Answer.duration())
                .expect("an answer");
            assert!(answer.reply.continues, "{:?}", answer.reply);
            assert_eq!(answer.reply.error, None);
            wire::read(&answer.reply.parameters).expect("an event")
        })
        .collect()
}

#[test]
fn an_observer_is_told_the_session_then_each_change_and_each_first_frame() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    assert_eq!(observation.agent(), &agent());
    assert!(
        observation
            .path()
            .ends_with("de.ts13.atomos.Compositor.Observation")
    );
    let calculator = window(1, "de.ts13.atomos.Calculator", 0);
    // Told before anybody observes: the observer is told it whole.
    assert_eq!(
        observation.tell(seen(std::slice::from_ref(&calculator))),
        []
    );
    let (mut client, number) = admitted(&mut observation);
    assert_eq!(observation.observers(), 1);
    observe(&mut client, &mut observation, number);
    assert_eq!(
        told(&mut client, 5),
        seen(std::slice::from_ref(&calculator)).told_whole()
    );
    // A window mapped and its first frame presented: told in that order,
    // the frame with its time, once.
    let editor = window(3, "de.ts13.atomos.TextEditor", 0);
    observation.presented([1, 3], 12_345_678_901);
    observation.presented([1, 3], 12_345_700_000);
    // The editor's frame is said once it is mapped; a frame of a window
    // gone is said never.
    assert_eq!(observation.tell(seen(std::slice::from_ref(&editor))), []);
    assert_eq!(
        told(&mut client, 2),
        [Event::Unmapped(1), Event::Mapped(editor.clone())]
    );
    assert_eq!(
        told(&mut client, 1),
        [Event::Presented(Presentation {
            number: 3,
            seconds: 12_345,
            nanoseconds: 678_901_000,
            clock: MONOTONIC,
        })]
    );
    // Nothing more of the editor; a window gone is forgotten as drawn, and
    // a frame time before the clock's start is said as its start.
    let again = window(4, "de.ts13.atomos.Calculator", 0);
    observation.presented([3, 4], -1);
    assert_eq!(observation.tell(seen(&[editor, again.clone()])), []);
    assert_eq!(
        told(&mut client, 2),
        [
            Event::Mapped(again),
            Event::Presented(Presentation {
                number: 4,
                seconds: 0,
                nanoseconds: 0,
                clock: MONOTONIC,
            })
        ]
    );
    // A client's unit is read once a window, and again for a new one.
    let mut asked = 0;
    for _ in 0..2 {
        assert_eq!(
            observation.unit(4, || {
                asked += 1;
                Some("app-x.service".to_owned())
            }),
            Some("app-x.service".to_owned())
        );
    }
    assert_eq!(asked, 1);
    assert_eq!(observation.tell(seen(&[])), []);
    assert_eq!(
        told(&mut client, 2),
        [Event::Unmapped(3), Event::Unmapped(4)]
    );
    assert_eq!(observation.unit(4, || None), None);
    // A unit not told is asked again, and kept once told.
    assert_eq!(observation.unit(5, || None), None);
    assert_eq!(
        observation.unit(5, || Some("app-y.service".to_owned())),
        Some("app-y.service".to_owned())
    );
    assert_eq!(
        observation.unit(5, || None),
        Some("app-y.service".to_owned())
    );
}

#[test]
fn an_observer_told_the_whole_learns_each_configure_acknowledged_before() {
    let acknowledged = Acknowledgement {
        number: 1,
        serial: 7,
        width: 640,
        height: 480,
    };
    let session = Seen {
        acknowledged: [(1, acknowledged)].into(),
        ..seen(&[window(1, "de.ts13.atomos.Calculator", 0)])
    };
    let whole = session.told_whole();
    assert_eq!(whole[1], Event::Acknowledged(acknowledged));
    assert_eq!(whole.len(), 6);
}

#[test]
fn an_observer_that_asks_faster_than_it_is_answered_holds_up_no_turn() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    let (mut client, mut raw, number) = admitted_raw(&mut observation);
    let info = Call::new("org.varlink.service.GetInfo", Map::new()).json();
    let asked = super::ANSWERED_MOST + 4;
    for _ in 0..asked {
        raw.write_all(&info).expect("written");
        raw.write_all(&[0]).expect("written");
    }
    // A turn answers its share, the next the rest.
    assert_eq!(observation.read(number), None);
    let within = Timeout::Answer.duration();
    for _ in 0..super::ANSWERED_MOST {
        assert_eq!(client.receive(within).expect("an answer").reply.error, None);
    }
    assert!(matches!(
        client.receive(std::time::Duration::ZERO),
        Err(atomos_varlink::connection::Error::TimedOut(_))
    ));
    assert_eq!(observation.read(number), None);
    for _ in super::ANSWERED_MOST..asked {
        assert_eq!(client.receive(within).expect("an answer").reply.error, None);
    }
    assert!(observation.serves(number));
}

#[test]
fn an_observer_given_up_reads_the_end_at_once_and_it_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    let (mut client, number) = admitted(&mut observation);
    assert_eq!(
        observation.give_up(number, "its socket was not watched"),
        Some((
            atomos_journal::Priority::Warning,
            &COMPOSITOR_OBSERVER_GIVEN_UP,
            "the observer, process 42, is given up: its socket was not watched".to_owned()
        ))
    );
    assert!(!observation.serves(number));
    assert_eq!(observation.give_up(number, "again"), None);
    assert!(matches!(
        client.receive(Timeout::Answer.duration()),
        Err(atomos_varlink::connection::Error::Ended)
    ));
}

#[test]
fn a_connection_the_admission_refuses_is_closed_unread_and_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    let mut stream = UnixStream::connect(observation.path()).expect("connected");
    stream
        .write_all(
            b"{\"method\":\"de.ts13.atomos.Compositor.Observation.Observe\",\"more\":true}\0",
        )
        .expect("written");
    let (served, said) = accept(&mut observation, |_| {
        Err(Refusal::Unadmitted {
            uid: 1000,
            pid: None,
            why: "atomos-testd.service runs as root, not as user 1000".to_owned(),
        })
    });
    assert_eq!(served, Vec::<u64>::new());
    assert_eq!(
        said,
        [(
            atomos_journal::Priority::Notice,
            &COMPOSITOR_OBSERVER_REFUSED,
            "an observer is refused, its connection closed unread: a process of user 1000 is \
             admitted by none of the rules: atomos-testd.service runs as root, not as user 1000"
                .to_owned()
        )]
    );
    assert_eq!(observation.observers(), 0);
    // The observer hears nothing but the end: the connection reset, as
    // the kernel ends one closed with what was sent on it unread.
    let mut client = Client::over(stream, wire::LIMIT);
    assert!(matches!(
        client.receive(Timeout::Answer.duration()),
        Err(atomos_varlink::connection::Error::Socket(
            atomos_syscall_process::Errno::CONNRESET
        ))
    ));
}

#[test]
fn no_more_observers_are_served_than_the_most() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    let clients: Vec<(Client, u64)> = (0..OBSERVERS_MOST)
        .map(|_| admitted(&mut observation))
        .collect();
    let _one_more = UnixStream::connect(observation.path()).expect("connected");
    let (served, said) = accept(&mut observation, |_| Ok(43));
    assert_eq!(served, Vec::<u64>::new());
    assert_eq!(
        said,
        [(
            atomos_journal::Priority::Notice,
            &COMPOSITOR_OBSERVER_REFUSED,
            format!(
                "an observer is refused, its connection closed unread: process 43 of the test \
                 agent's unit would be one more than the {OBSERVERS_MOST} served at once"
            )
        )]
    );
    assert_eq!(observation.observers(), OBSERVERS_MOST);
    // Each served has its own socket to watch; one not served has none.
    for (_, number) in &clients {
        assert!(observation.descriptor(*number).expect("served").is_ok());
    }
    assert!(observation.descriptor(u64::MAX).is_none());
}

#[test]
fn what_an_observer_asks_besides_observe_changes_nothing() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    let (mut client, mut raw, number) = admitted_raw(&mut observation);
    let within = Timeout::Answer.duration();
    let ask = |client: &mut Client, observation: &mut Observation, call: Call| {
        client.send(&call, Vec::new(), within).expect("sent");
        assert_eq!(observation.read(number), None);
        client.receive(within).expect("an answer").reply
    };
    // Observe without `more`: refused.
    let refused = ask(
        &mut client,
        &mut observation,
        Call::new(wire::OBSERVE, Map::new()),
    );
    assert_eq!(
        refused.error.as_deref(),
        Some("org.varlink.service.ExpectedMore")
    );
    // A method the interface has not, and one of another interface.
    for method in [
        "de.ts13.atomos.Compositor.Observation.Lock",
        "de.ts13.atomos.Compositor.Launch",
    ] {
        let refused = ask(&mut client, &mut observation, Call::new(method, Map::new()));
        assert_eq!(
            refused.error.as_deref(),
            Some("org.varlink.service.MethodNotFound"),
            "{method}"
        );
    }
    // The service interface says what it is, and describes the interface.
    let info = ask(
        &mut client,
        &mut observation,
        Call::new("org.varlink.service.GetInfo", Map::new()),
    );
    assert_eq!(
        info.parameters.get("interfaces"),
        Some(&atomos_json::json!([
            "org.varlink.service",
            "de.ts13.atomos.Compositor.Observation"
        ]))
    );
    let mut asked = Map::new();
    asked.insert(
        "interface".to_owned(),
        Value::String(wire::INTERFACE.to_owned()),
    );
    let described = ask(
        &mut client,
        &mut observation,
        Call::new("org.varlink.service.GetInterfaceDescription", asked),
    );
    assert_eq!(
        described.parameters.get("description"),
        Some(&Value::String(wire::DESCRIPTION.to_owned()))
    );
    // A one-way call is answered with nothing; a reply where only calls
    // come is passed over; and the observer is still served, and told.
    let mut oneway = Call::new("org.varlink.service.GetInfo", Map::new());
    oneway.oneway = true;
    client.send(&oneway, Vec::new(), within).expect("sent");
    raw.write_all(b"{\"parameters\":{}}\0").expect("written");
    assert_eq!(observation.read(number), None);
    observe(&mut client, &mut observation, number);
    // Asked twice, it is told once.
    observe(&mut client, &mut observation, number);
    assert_eq!(told(&mut client, 4), Seen::default().told_whole());
    assert_eq!(observation.tell(seen(&[])), []);
    assert_eq!(told(&mut client, 1), [Event::Idle(true)]);
    assert!(observation.serves(number));
}

#[test]
fn an_observer_that_ends_or_says_what_is_no_call_is_given_up_and_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    let gone = |observation: &mut Observation, number: u64, why: &str| {
        let said = observation.read(number).expect("said");
        assert_eq!(said.0, atomos_journal::Priority::Info);
        assert_eq!(said.1, &COMPOSITOR_OBSERVER_GONE);
        assert!(
            said.2
                .starts_with(&format!("the observer, process 42, is gone: {why}")),
            "{said:?}"
        );
        assert!(!observation.serves(number));
    };
    // Ended.
    let (client, number) = admitted(&mut observation);
    drop(client);
    gone(&mut observation, number, "it ended its connection");
    // What is no message.
    let stream = UnixStream::connect(observation.path()).expect("connected");
    let (served, _) = accept(&mut observation, |_| Ok(42));
    (&stream).write_all(b"{not json}\0").expect("written");
    gone(&mut observation, served[0], "");
    // A message longer than the most.
    let stream = UnixStream::connect(observation.path()).expect("connected");
    let (served, _) = accept(&mut observation, |_| Ok(42));
    (&stream)
        .write_all(&vec![b' '; wire::LIMIT + 1])
        .expect("written");
    gone(&mut observation, served[0], "");
    // An observer no longer served is read as nothing.
    assert_eq!(observation.read(served[0]), None);
}

#[test]
fn an_observer_that_reads_too_little_or_whose_socket_fails_is_given_up() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    // One that never reads what it is told.
    let (mut slow, number) = admitted(&mut observation);
    observe(&mut slow, &mut observation, number);
    let mut said = Vec::new();
    let mut x = 0;
    while said.is_empty() {
        x += 1;
        assert!(
            usize::try_from(x).expect("small") * 64 < QUEUED_MOST * 4,
            "never given up"
        );
        said = observation.tell(seen(&[window(1, &"a".repeat(200), x)]));
    }
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].0, atomos_journal::Priority::Warning);
    assert_eq!(said[0].1, &COMPOSITOR_OBSERVER_GIVEN_UP);
    assert!(
        said[0]
            .2
            .starts_with("the observer, process 42, is given up: it left "),
        "{said:?}"
    );
    assert!(said[0].2.ends_with(&format!("more than {QUEUED_MOST}")));
    assert!(!observation.serves(number));
    // One gone before it is told.
    let (gone, number) = admitted(&mut observation);
    let mut gone = gone;
    observe(&mut gone, &mut observation, number);
    drop(gone);
    let said = observation.tell(seen(&[window(2, "b", 0)]));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].2.contains("is given up: "), "{said:?}");
}

#[test]
fn the_socket_is_bound_anew_in_the_compositor_s_directory_and_taken_away_with_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join(wire::INTERFACE);
    // One left by a compositor before is taken away.
    let left = std::os::unix::net::UnixListener::bind(&path).expect("bound");
    drop(left);
    let observation = listening(directory.path());
    assert!(observation.accepting().is_ok());
    assert!(path.exists());
    drop(observation);
    assert!(!path.exists());
    // What cannot be bound is said with its place: a directory in its
    // place, and a directory that is not there.
    std::fs::create_dir(&path).expect("a directory in its place");
    let unbound: Unbound = Observation::listen(directory.path(), agent()).expect_err("unbound");
    assert_eq!(
        unbound.to_string(),
        format!(
            "the observation's socket could not be bound at {}",
            path.display()
        )
    );
    let nowhere = directory.path().join("gone");
    assert!(Observation::listen(&nowhere, agent()).is_err());
}

#[test]
fn a_connection_the_listener_cannot_accept_ends_the_turn_s_accepting_and_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    // A socket that listens for nothing in its place, made readable: the
    // kernel answers each accept that it is invalid.
    let (connected, other) = UnixStream::pair().expect("a pair");
    observation.listener = UnixListener::from(std::os::fd::OwnedFd::from(connected));
    (&other).write_all(b"ready").expect("written");
    let mut event_loop = EventLoop::<Vec<Said>>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(
            observation.accepting().expect("its accepting"),
            |accepted, said: &mut Vec<Said>| match accepted {
                Accepted::Refused {
                    said: Some(line), ..
                } => said.push(line),
                unrefused => panic!("not refused: {unrefused:?}"),
            },
        )
        .expect("watched");
    let mut said = Vec::new();
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut said)
        .expect("a turn");
    // Said once, on the serving loop's accepting path, by where it
    // listens; the socket then pauses.
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, atomos_journal::Priority::Warning);
    assert_eq!(said[0].1, &CONNECTION_NOT_ACCEPTED);
    assert!(
        said[0].2.starts_with(&format!(
            "{}: a connection could not be accepted, 1 time(s) in a row: ",
            observation.path().display()
        )),
        "{said:?}"
    );
    assert_eq!(observation.observers(), 0);
}

/// Requirement: an input device the session took is told, by its event
/// node alone, only to the observers observing as it is taken -- none told
/// it while nobody observes, none admitted later, none admitted that has
/// not asked to observe. Technique: equivalence partitioning of who
/// observes as a device is taken. Oracle: the replies each client reads,
/// whole.
#[test]
fn a_device_taken_is_told_by_its_node_to_the_observers_observing_alone() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut observation = listening(directory.path());
    let whole = seen(&[]).told_whole();
    // Taken while nobody observes: said to nobody, and to nobody after.
    observation.attached("event4".to_owned());
    assert_eq!(observation.tell(seen(&[])), []);
    let (mut client, number) = admitted(&mut observation);
    observe(&mut client, &mut observation, number);
    assert_eq!(told(&mut client, whole.len()), whole);
    // Admitted, not yet observing: not told what is taken now.
    let (mut later, later_number) = admitted(&mut observation);
    observation.attached("event5".to_owned());
    assert_eq!(observation.tell(seen(&[])), []);
    // Told by its node alone: the reply's one field, the node's name.
    let answer = client
        .receive(Timeout::Answer.duration())
        .expect("an answer");
    assert!(answer.reply.continues);
    assert_eq!(
        Value::Object(answer.reply.parameters),
        atomos_json::json!({ "attached": "event5" })
    );
    assert!(client.receive(std::time::Duration::ZERO).is_err());
    // The one admitted before observes now: the session as it is, and no
    // device taken before.
    observe(&mut later, &mut observation, later_number);
    assert_eq!(told(&mut later, whole.len()), whole);
    assert_eq!(observation.tell(seen(&[])), []);
    assert!(later.receive(std::time::Duration::ZERO).is_err());
    // A name over the interface's bound is never said.
    observation.attached("e".repeat(wire::WORD_MOST + 1));
    observation.attached("event6".to_owned());
    assert_eq!(observation.tell(seen(&[])), []);
    for observer in [&mut client, &mut later] {
        assert_eq!(
            told(&mut *observer, 1),
            [Event::Attached("event6".to_owned())]
        );
        assert!(observer.receive(std::time::Duration::ZERO).is_err());
    }
}
