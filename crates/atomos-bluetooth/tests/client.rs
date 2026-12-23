// SPDX-License-Identifier: Apache-2.0

//! The client against a BlueZ of the test's own on a bus of the test's
//! own: what it reads and follows, what it asks, how a pairing goes for
//! each way of pairing, what it believes of whom, and BlueZ leaving and
//! coming back.

mod common;

use std::os::fd::AsFd as _;
use std::time::Duration;

use atomos_bluetooth::agent::{self, Answer, Notice, Question};
use atomos_bluetooth::client::{Bluetooth, Error, Event, Failure, LONGEST_VISIBLE};
use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::Value;

use common::bluez::{FAR_AWAY, HCI0, HEADSET, Mock, PATIENCE, Pairing, TRYING, add};
use common::bus::{Bus, connected, started};
use common::values::{path, properties, strings};

/// A device the tests add.
const KEYBOARD: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_14";

/// How long one wait for the next message is while a test's thread asks
/// beside, and how long nothing is to happen after a change followed.
const QUIET: Duration = Duration::from_millis(300);

/// A device the tests add while the person pairs.
const MOUSE: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_15";

/// The question asked now answered by its serial, as Settings answers the
/// question it shows.
trait Answering {
    /// `answer` to the question asked now.
    fn answer_asked(&mut self, answer: Answer) -> Result<(), Error>;

    /// The question asked now accepted: a comparison confirmed by the
    /// digits it shows.
    fn accept(&mut self) -> Result<(), Error>;
}

impl Answering for Bluetooth {
    fn answer_asked(&mut self, answer: Answer) -> Result<(), Error> {
        // Nothing asked: an answer to no question, refused as such.
        let serial = self.question().map_or(0, |(serial, _)| serial);
        self.answer(serial, answer)
    }

    fn accept(&mut self) -> Result<(), Error> {
        let answer = match self.question() {
            Some((_, Question::Compare { passkey, .. })) => Answer::Passkey(*passkey),
            _ => Answer::Yes,
        };
        self.answer_asked(answer)
    }
}

fn opened(bus: &Bus) -> Bluetooth {
    Bluetooth::open(bus.address())
        .unwrap_or_else(|error| panic!("the client: {}", atomos_error::said(&error)))
}

/// The events up to the first `wanted` matches, that one last.
fn until(bluetooth: &mut Bluetooth, wanted: impl Fn(&Event) -> bool) -> Vec<Event> {
    let mut events = Vec::new();
    loop {
        let event = bluetooth
            .next(PATIENCE)
            .unwrap_or_else(|error| panic!("next: {}", atomos_error::said(&error)))
            .unwrap_or_else(|| panic!("nothing happened after {events:?}"));
        let done = wanted(&event);
        events.push(event);
        if done {
            return events;
        }
    }
}

/// What `asking` -- on a thread beside -- returns, `bluetooth` followed
/// meanwhile, each message changing nothing: nothing waits on a time, as
/// the client is followed until the thread is done.
fn beside<T: Send>(bluetooth: &mut Bluetooth, asking: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        let asking = scope.spawn(asking);
        while !asking.is_finished() {
            assert_eq!(bluetooth.next(QUIET).expect("next"), None);
        }
        asking.join().expect("asked")
    })
}

/// The agent the mock holds registered.
fn registered(mock: &Mock) -> bool {
    mock.seen.lock().expect("seen").agent.is_some()
}

fn headset() -> ObjectPath {
    path(HEADSET)
}

fn hci0() -> ObjectPath {
    path(HCI0)
}

/// What `mock` saw set.
fn sets(mock: &Mock) -> Vec<String> {
    mock.seen.lock().expect("seen").sets.clone()
}

/// The bus asked for its ID on `connection`, and answered: D-Bus's
/// ordering barrier. The bus reads a connection's messages in order, so
/// what `connection` sent before is routed by then, each to its
/// receiver's queue behind what was routed there before. And the bus
/// writes what a round of its loop routed to each receiver's socket, as
/// far as the socket takes it, before it reads the next round's -- the
/// question's at the earliest --, so what it routed in an earlier round
/// than the question's is in its receivers' sockets.
fn round_trip(connection: &mut Connection) {
    let call = Message::method_call("/org/freedesktop/DBus", "GetId")
        .and_then(|call| call.with_interface("org.freedesktop.DBus"))
        .and_then(|call| call.with_destination("org.freedesktop.DBus"))
        .expect("a call");
    connection
        .call(&call, PATIENCE)
        .unwrap_or_else(|error| panic!("the bus's ID: {}", atomos_error::said(&error)));
}

#[test]
fn what_bluez_holds_is_read_and_followed_as_it_changes() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    assert!(bluetooth.present());
    let _ = bluetooth.as_fd();
    let adapter = &bluetooth.objects().adapters[&hci0()];
    assert!(!adapter.powered);
    let device = &bluetooth.objects().devices[&headset()];
    assert_eq!(
        (device.label(), device.battery),
        ("Headset".to_owned(), Some(90))
    );

    bluetooth.power(&hci0(), true).expect("powered");
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(bluetooth.objects().adapters[&hci0()].powered);

    mock.control(
        "AddDevice",
        vec![
            Value::ObjectPath(path(KEYBOARD)),
            Value::from("00:1A:7D:DA:71:14"),
            Value::from("Keyboard"),
        ],
    );
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert_eq!(bluetooth.objects().devices_of(&hci0()).count(), 2);
    assert_eq!(bluetooth.next(QUIET).expect("next"), None);
}

#[test]
fn the_machine_is_discoverable_only_for_a_bounded_time() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    for refused in [
        Duration::ZERO,
        Duration::from_millis(999),
        LONGEST_VISIBLE + Duration::from_secs(1),
    ] {
        let error = bluetooth.visible(&hci0(), refused).expect_err("refused");
        assert!(
            matches!(error, Error::Visible(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error
                .to_string()
                .starts_with("an adapter is discoverable for a second up to")
        );
    }
    bluetooth
        .visible(&hci0(), Duration::from_secs(60))
        .expect("visible");
    bluetooth.hide(&hci0()).expect("hidden");
    assert_eq!(
        sets(&mock),
        [
            "org.bluez.Adapter1.DiscoverableTimeout=Uint32(60)",
            "org.bluez.Adapter1.Discoverable=Boolean(true)",
            "org.bluez.Adapter1.Discoverable=Boolean(false)",
        ]
    );
    // Each followed -- the time, shown, and hidden again -- and what BlueZ
    // holds read once more after the agent of the invitation went.
    while let Some(event) = bluetooth.next(QUIET).expect("next") {
        assert_eq!(event, Event::Changed);
    }
    assert!(!registered(&mock));
    let adapter = &bluetooth.objects().adapters[&hci0()];
    assert_eq!(
        (adapter.discoverable, adapter.discoverable_timeout),
        (false, 60)
    );
}

#[test]
fn a_search_reports_each_device_once_and_stops_when_asked() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    bluetooth.discover(&hci0()).expect("searching");
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(bluetooth.objects().adapters[&hci0()].discovering);
    bluetooth.stop_discovering(&hci0()).expect("stopped");
    let calls = mock.calls();
    assert!(
        calls.ends_with(&[
            "org.bluez.Adapter1.SetDiscoveryFilter".to_owned(),
            "org.bluez.Adapter1.StartDiscovery".to_owned(),
            "org.bluez.Adapter1.StopDiscovery".to_owned(),
        ]),
        "{calls:?}"
    );
}

#[test]
fn an_adapter_or_device_bluez_does_not_hold_is_refused_before_asking() {
    let bus = started();
    let _mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    let nowhere = path("/org/bluez/hci9");
    let stranger = path("/org/bluez/hci0/dev_66_66_66_66_66_66");
    let refusals = [
        bluetooth.power(&nowhere, true),
        bluetooth.visible(&nowhere, Duration::from_secs(1)),
        bluetooth.hide(&nowhere),
        bluetooth.discover(&nowhere),
        bluetooth.stop_discovering(&nowhere),
        bluetooth.pair(&stranger),
        bluetooth.cancel_pairing(&stranger),
        bluetooth.connect(&stranger),
        bluetooth.disconnect(&stranger),
        bluetooth.forget(&stranger),
    ];
    for refusal in refusals {
        let error = refusal.expect_err("refused");
        assert!(
            matches!(error, Error::Unknown(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().starts_with("BlueZ holds no "),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_refusal_of_bluez_s_is_handed_on_with_its_name() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    mock.control("Refuse", vec![Value::from("Power")]);
    let error = bluetooth.power(&hci0(), true).expect_err("refused");
    assert!(
        matches!(
            &error,
            Error::Bus(atomos_dbus::connection::Error::Refused { name, .. })
                if name == "org.bluez.Error.Blocked"
        ),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_pairing_compares_digits_with_the_person_and_trusts_the_device() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(123_456));
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    // One pairing at a time.
    assert!(matches!(bluetooth.pair(&headset()), Err(Error::Pairing)));
    let asked = until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    assert_eq!(
        asked,
        [Event::Asked(Question::Compare {
            device: headset(),
            passkey: 123_456
        })]
    );
    // Registered while the person is asked.
    let (_, at, capability) = mock
        .seen
        .lock()
        .expect("seen")
        .agent
        .clone()
        .expect("registered");
    assert_eq!(
        (at.as_str(), capability.as_str()),
        (agent::PATH, agent::CAPABILITY)
    );
    bluetooth.accept().expect("answered");
    let events = until(&mut bluetooth, |event| matches!(event, Event::Paired(_)));
    assert_eq!(events, [Event::Changed, Event::Paired(headset())]);
    let device = &bluetooth.objects().devices[&headset()];
    assert!(device.paired && device.bonded);
    assert_eq!(sets(&mock), ["org.bluez.Device1.Trusted=Boolean(true)"]);
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(bluetooth.objects().devices[&headset()].trusted);
    // The agent is BlueZ's default for the pairing alone, and gone after.
    assert!(mock.seen.lock().expect("seen").agent.is_none());
    let agent_calls: Vec<String> = mock
        .calls()
        .into_iter()
        .filter(|call| call.starts_with("org.bluez.AgentManager1.") || call.ends_with(".Pair"))
        .collect();
    assert_eq!(
        agent_calls,
        [
            "org.bluez.AgentManager1.RegisterAgent",
            "org.bluez.AgentManager1.RequestDefaultAgent",
            "org.bluez.Device1.Pair",
            "org.bluez.AgentManager1.UnregisterAgent",
        ]
    );
}

#[test]
fn a_default_agent_bluez_refuses_ends_the_pairing_before_it_starts() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    mock.control("Refuse", vec![Value::from("Default")]);
    let error = bluetooth.pair(&headset()).expect_err("refused");
    assert!(
        matches!(
            &error,
            Error::Bus(atomos_dbus::connection::Error::Refused { name, .. })
                if name == "org.bluez.Error.DoesNotExist"
        ),
        "{}",
        atomos_error::said(&error)
    );
    // Unregistered again, and nothing waits: a pairing may be asked anew.
    assert!(!registered(&mock));
    assert!(!mock.calls().contains(&"org.bluez.Device1.Pair".to_owned()));
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
}

#[test]
fn a_person_who_declines_fails_the_pairing_as_declined() {
    let bus = started();
    let _mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    // Other digits than those compared are refused, and the question
    // stays.
    assert!(matches!(
        bluetooth.answer_asked(Answer::Passkey(2)),
        Err(Error::Agent(agent::Error::Unanswerable))
    ));
    bluetooth.answer_asked(Answer::No).expect("answered");
    let events = until(&mut bluetooth, |event| {
        matches!(event, Event::NotPaired { .. })
    });
    let [
        Event::NotPaired {
            device,
            failure,
            said,
        },
    ] = events.as_slice()
    else {
        panic!("{events:?}");
    };
    assert_eq!((device, *failure), (&headset(), Failure::Declined));
    assert!(
        said.starts_with("org.bluez.Error.AuthenticationRejected: "),
        "{said}"
    );
    // Nothing is asked any more.
    assert!(matches!(
        bluetooth.accept(),
        Err(Error::Agent(agent::Error::Unasked))
    ));
}

#[test]
fn a_pairing_takes_the_digits_the_device_shows() {
    let bus = started();
    let _mock = Mock::start(&bus, Pairing::Enter);
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    let asked = until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    assert_eq!(asked, [Event::Asked(Question::Enter { device: headset() })]);
    bluetooth
        .answer_asked(Answer::Passkey(123_456))
        .expect("answered");
    until(&mut bluetooth, |event| *event == Event::Paired(headset()));
}

#[test]
fn a_pairing_shows_the_digits_to_type_on_the_device() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Show(42));
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    let shown = until(&mut bluetooth, |event| matches!(event, Event::Shown(_)));
    assert_eq!(
        shown,
        [Event::Shown(Notice {
            device: headset(),
            passkey: 42,
            entered: 0
        })]
    );
    mock.control("Typed", Vec::new());
    let ended = until(&mut bluetooth, |event| matches!(event, Event::Paired(_)));
    assert_eq!(ended, [Event::Changed, Event::Paired(headset())]);
}

#[test]
fn a_pairing_bluez_fails_is_said_as_its_failure() {
    let bus = started();
    let _mock = Mock::start(&bus, Pairing::Fail("AuthenticationFailed"));
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    let events = until(&mut bluetooth, |_| true);
    assert!(
        matches!(
            events.as_slice(),
            [Event::NotPaired {
                failure: Failure::Authentication,
                ..
            }]
        ),
        "{events:?}"
    );
    bluetooth.cancel_pairing(&headset()).expect("cancelled");
}

#[test]
fn a_question_bluez_withdraws_is_no_longer_shown() {
    let bus = started();
    let _mock = Mock::start(&bus, Pairing::Withdrawn);
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    let events = until(&mut bluetooth, |event| {
        matches!(event, Event::NotPaired { .. })
    });
    assert!(
        matches!(
            events.as_slice(),
            [
                Event::Asked(Question::Compare { .. }),
                Event::Withdrawn,
                Event::NotPaired {
                    failure: Failure::Cancelled,
                    ..
                }
            ]
        ),
        "{events:?}"
    );
    assert!(matches!(
        bluetooth.accept(),
        Err(Error::Agent(agent::Error::Unasked))
    ));
}

#[test]
fn a_question_nobody_asked_for_is_refused_and_never_shown() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(7));
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    // While the person compares the headset's digits, BlueZ asks about a
    // device nearby, as a stranger's request makes it.
    let stranger = path("/org/bluez/hci0/dev_66_66_66_66_66_66");
    // Answered, and nothing to show.
    beside(&mut bluetooth, || {
        mock.control("Ask", vec![Value::ObjectPath(stranger)]);
    });
    assert_eq!(
        mock.seen.lock().expect("seen").unsolicited,
        ["org.bluez.Error.Rejected"]
    );
    // The person's question stands, and is answered.
    bluetooth.accept().expect("answered");
    until(&mut bluetooth, |event| *event == Event::Paired(headset()));
}

#[test]
fn only_bluez_is_believed_and_only_bluez_may_ask_the_agent() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    let client = mock
        .seen
        .lock()
        .expect("seen")
        .client
        .clone()
        .expect("the client");
    let mut stranger = connected(&bus);
    // A signal that says the headset paired, sent the client by name.
    let spoofed = Message::signal(
        HEADSET,
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
    )
    .and_then(|signal| signal.with_destination(&client))
    .and_then(|signal| {
        signal.with_body(vec![
            Value::from("org.bluez.Device1"),
            properties(vec![("Paired".to_owned(), Value::from(true))]),
            strings(&[]),
        ])
    })
    .expect("a signal");
    stranger.send(&spoofed, PATIENCE).expect("sent");
    // An answer to nothing the client waits for.
    let asked = Message::method_call("/", "Nothing")
        .and_then(|call| call.with_sender(&client))
        .and_then(|call| call.encode(std::num::NonZeroU32::MAX))
        .and_then(|bytes| Message::read(&bytes))
        .expect("a call");
    stranger
        .send(
            &Message::method_return(&asked).expect("an answer"),
            PATIENCE,
        )
        .expect("sent");
    // A question to the agent, from the stranger: answered after what it
    // sent before, as the bus keeps one sender's order.
    let question = Message::method_call(agent::PATH, "RequestConfirmation")
        .and_then(|call| call.with_interface(agent::INTERFACE))
        .and_then(|call| call.with_destination(&client))
        .and_then(|call| call.with_body(vec![Value::ObjectPath(headset()), Value::from(1_u32)]))
        .expect("a call");
    let answered = beside(&mut bluetooth, move || stranger.call(&question, PATIENCE));
    assert!(!bluetooth.objects().devices[&headset()].paired);
    assert!(
        matches!(
            answered,
            Err(atomos_dbus::connection::Error::Refused { ref name, .. })
                if name == "org.freedesktop.DBus.Error.AccessDenied"
        ),
        "{answered:?}"
    );
}

#[test]
fn a_device_connects_disconnects_and_is_forgotten() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    bluetooth.connect(&headset()).expect("connecting");
    let events = until(&mut bluetooth, |event| matches!(event, Event::Connected(_)));
    assert_eq!(events, [Event::Changed, Event::Connected(headset())]);
    assert!(bluetooth.objects().devices[&headset()].connected);
    bluetooth.disconnect(&headset()).expect("disconnected");
    mock.control(
        "AddDevice",
        vec![
            Value::ObjectPath(path(KEYBOARD)),
            Value::from("00:1A:7D:DA:71:14"),
            Value::from(FAR_AWAY),
        ],
    );
    until(&mut bluetooth, |_| true);
    bluetooth.connect(&path(KEYBOARD)).expect("connecting");
    let events = until(&mut bluetooth, |event| {
        matches!(event, Event::NotConnected { .. })
    });
    assert!(
        matches!(
            events.as_slice(),
            [Event::NotConnected {
                failure: Failure::Unreachable,
                ..
            }]
        ),
        "{events:?}"
    );
    bluetooth.forget(&headset()).expect("forgotten");
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(!bluetooth.objects().devices.contains_key(&headset()));
    assert!(
        mock.calls()
            .contains(&"org.bluez.Device1.Disconnect".to_owned())
    );
}

#[test]
fn bluez_leaving_empties_what_is_held_and_its_return_reads_it_again() {
    let bus = started();
    // Opened before BlueZ is on the bus: nothing held.
    let mut bluetooth = opened(&bus);
    assert!(!bluetooth.present());
    assert!(bluetooth.objects().adapters.is_empty());
    let mock = Mock::start(&bus, Pairing::Compare(1));
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(bluetooth.present());
    // A pairing and a connection that wait when BlueZ goes: each fails
    // with it, after BlueZ's going is said.
    add(&mock, KEYBOARD, "00:1A:7D:DA:71:14", TRYING);
    until(&mut bluetooth, |_| true);
    bluetooth.connect(&path(KEYBOARD)).expect("connecting");
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    drop(mock);
    let events = until(&mut bluetooth, |event| {
        matches!(event, Event::NotPaired { .. })
    });
    // The connection was asked first: its serial is the lower.
    assert!(
        matches!(
            events.as_slice(),
            [
                Event::Gone,
                Event::NotConnected {
                    failure: Failure::Gone,
                    ..
                },
                Event::NotPaired {
                    failure: Failure::Gone,
                    ..
                }
            ]
        ),
        "{events:?}"
    );
    assert!(!bluetooth.present());
    assert!(bluetooth.objects().devices.is_empty());
    // And back: the agent registers with the new one.
    let again = Mock::start(&bus, Pairing::Compare(1));
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    assert!(again.seen.lock().expect("seen").agent.is_some());
    bluetooth.accept().expect("answered");
    until(&mut bluetooth, |event| matches!(event, Event::Paired(_)));
}

#[test]
fn signals_let_go_in_a_flood_are_read_again_whole() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    // More than the connection keeps while a call waits (16 MiB): the
    // power's own signal among those let go.
    mock.control("Flood", vec![Value::from(300_u32)]);
    bluetooth.power(&hci0(), true).expect("powered");
    assert!(bluetooth.pending());
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(bluetooth.objects().adapters[&hci0()].powered);
}

#[test]
fn a_stranger_s_flood_while_a_call_waits_costs_nothing_bluez_says() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    let client = mock
        .seen
        .lock()
        .expect("seen")
        .client
        .clone()
        .expect("the client");
    // More than the connection keeps while a call waits (16 MiB), sent
    // the client by name by another program; the bus has read all of it
    // once it answers that program.
    let mut stranger = connected(&bus);
    let filler = "x".repeat(64 * 1024);
    for _ in 0..300 {
        let signal = Message::signal(HCI0, "org.freedesktop.DBus.Properties", "PropertiesChanged")
            .and_then(|signal| signal.with_destination(&client))
            .and_then(|signal| {
                signal.with_body(vec![
                    Value::from("org.bluez.Adapter1"),
                    properties(vec![("Filler".to_owned(), Value::from(filler.as_str()))]),
                    strings(&[]),
                ])
            })
            .expect("a signal");
        stranger.send(&signal, PATIENCE).expect("sent");
    }
    stranger
        .name_owner("org.bluez", PATIENCE)
        .expect("the bus answers");
    let read_whole = |mock: &Mock| {
        mock.calls()
            .iter()
            .filter(|call| call.ends_with(".GetManagedObjects"))
            .count()
    };
    let before = read_whole(&mock);
    // The flood read and let go while the switch waits for its answer:
    // BlueZ's own signal kept, and nothing read again.
    bluetooth.power(&hci0(), true).expect("powered");
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(bluetooth.objects().adapters[&hci0()].powered);
    assert_eq!(
        read_whole(&mock),
        before,
        "nothing let go, nothing read again"
    );
}

#[test]
fn bluez_s_errors_are_told_as_failures_a_person_understands() {
    for (name, failure) in [
        ("org.bluez.Error.AuthenticationRejected", Failure::Declined),
        ("org.bluez.Error.Rejected", Failure::Declined),
        (
            "org.bluez.Error.AuthenticationFailed",
            Failure::Authentication,
        ),
        ("org.bluez.Error.AuthenticationTimeout", Failure::TimedOut),
        (
            "org.bluez.Error.ConnectionAttemptFailed",
            Failure::Unreachable,
        ),
        ("org.bluez.Error.NotReady", Failure::Unreachable),
        ("org.bluez.Error.AlreadyExists", Failure::Already),
        ("org.bluez.Error.AlreadyConnected", Failure::Already),
        ("org.bluez.Error.InProgress", Failure::Already),
        ("org.bluez.Error.AuthenticationCanceled", Failure::Cancelled),
        ("org.bluez.Error.Canceled", Failure::Cancelled),
        ("org.bluez.Error.Failed", Failure::Other),
        ("org.freedesktop.DBus.Error.NoReply", Failure::Other),
    ] {
        assert_eq!(Failure::of(name), failure, "{name}");
    }
}

#[test]
fn a_bus_that_cannot_be_reached_is_said() {
    let error =
        Bluetooth::open("unix:path=/nonexistent/atomos-bluetooth/bus").expect_err("refused");
    assert!(
        matches!(error, Error::Bus(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.to_string(), "the system bus failed");
}

#[test]
fn a_device_forgotten_while_the_person_pairs_that_bonds_again_is_forgotten() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    // A keyboard the person paired before.
    add(&mock, KEYBOARD, "00:1A:7D:DA:71:14", "Keyboard");
    mock.control("Bond", vec![Value::ObjectPath(path(KEYBOARD))]);
    let keyboard = path(KEYBOARD);
    while !bluetooth
        .objects()
        .devices
        .get(&keyboard)
        .is_some_and(|held| held.paired)
    {
        assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    }
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    // Forgotten while the person compares the headset's digits, and a
    // device with its address -- the keyboard's, or one that took it --
    // bonds again as the kernel lets one that asks for no protection.
    bluetooth.forget(&keyboard).expect("forgotten");
    while bluetooth.objects().devices.contains_key(&keyboard) {
        assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    }
    add(&mock, KEYBOARD, "00:1A:7D:DA:71:14", "Keyboard");
    mock.control("Bond", vec![Value::ObjectPath(path(KEYBOARD))]);
    let events = until(&mut bluetooth, |event| matches!(event, Event::Unbidden(_)));
    assert_eq!(events.last(), Some(&Event::Unbidden(keyboard.clone())));
    let removed = mock
        .calls()
        .into_iter()
        .filter(|call| call.ends_with(".RemoveDevice"));
    assert_eq!(removed.count(), 2);
}

#[test]
fn a_device_forgotten_unbidden_whose_removal_lingers_is_forgotten_once() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    // BlueZ answers the removal of a bond the person did not ask for, and
    // says the device changed before it says the device is gone.
    mock.control("Linger", Vec::new());
    add(&mock, KEYBOARD, "00:1A:7D:DA:71:14", "Keyboard");
    mock.control("Bond", vec![Value::ObjectPath(path(KEYBOARD))]);
    let events = until(&mut bluetooth, |event| matches!(event, Event::Unbidden(_)));
    assert_eq!(events.last(), Some(&Event::Unbidden(path(KEYBOARD))));
    while bluetooth.objects().devices.contains_key(&path(KEYBOARD)) {
        let events = until(&mut bluetooth, |_| true);
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Unbidden(_))),
            "{events:?}"
        );
    }
    let removed = mock
        .calls()
        .into_iter()
        .filter(|call| call.ends_with(".RemoveDevice"));
    assert_eq!(removed.count(), 1);
}

#[test]
fn a_device_that_bonds_unbidden_while_the_person_pairs_is_forgotten() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    // While the person compares the headset's digits, a keyboard nearby
    // bonds as the kernel lets one that asks for no protection.
    add(&mock, KEYBOARD, "00:1A:7D:DA:71:14", "Keyboard");
    mock.control("Bond", vec![Value::ObjectPath(path(KEYBOARD))]);
    let events = until(&mut bluetooth, |event| matches!(event, Event::Unbidden(_)));
    assert_eq!(
        events,
        [
            Event::Changed,
            Event::Changed,
            Event::Unbidden(path(KEYBOARD))
        ]
    );
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(!bluetooth.objects().devices.contains_key(&path(KEYBOARD)));
    // The device the person pairs is theirs.
    bluetooth.accept().expect("answered");
    let events = until(&mut bluetooth, |event| matches!(event, Event::Paired(_)));
    assert_eq!(events, [Event::Changed, Event::Paired(headset())]);
    // Outside a pairing, a device paired -- by root's bluetoothctl, say --
    // is left alone.
    add(&mock, MOUSE, "00:1A:7D:DA:71:15", "Mouse");
    mock.control("Bond", vec![Value::ObjectPath(path(MOUSE))]);
    let mouse = path(MOUSE);
    while !bluetooth
        .objects()
        .devices
        .get(&mouse)
        .is_some_and(|held| held.paired)
    {
        assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    }
    assert_eq!(bluetooth.next(QUIET).expect("next"), None);
    let removed = mock
        .calls()
        .into_iter()
        .filter(|call| call.ends_with(".RemoveDevice"));
    assert_eq!(removed.count(), 1);
}

#[test]
fn a_pairing_is_said_and_its_agent_released_where_bluez_refuses_what_follows() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    // The trust refused: the error said first, the pairing after it, and
    // the agent released all the same.
    mock.control("Refuse", vec![Value::from("Trust")]);
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    bluetooth.accept().expect("answered");
    // The device's change first, then BlueZ's answer, and the refusal.
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    let refused = bluetooth.next(PATIENCE).err();
    assert!(
        matches!(
            &refused,
            Some(Error::Bus(atomos_dbus::connection::Error::Refused { name, .. }))
                if name == "org.bluez.Error.Failed"
        ),
        "{refused:?}"
    );
    assert!(bluetooth.pending());
    let events = until(&mut bluetooth, |event| matches!(event, Event::Paired(_)));
    assert_eq!(events, [Event::Paired(headset())]);
    assert!(!registered(&mock));
}

#[test]
fn a_machine_whose_agent_could_not_be_released_is_hidden_all_the_same() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    bluetooth
        .visible(&hci0(), Duration::from_secs(60))
        .expect("visible");
    mock.control("Refuse", vec![Value::from("Unregister")]);
    assert!(bluetooth.hide(&hci0()).is_err());
    assert_eq!(
        sets(&mock).last().map(String::as_str),
        Some("org.bluez.Adapter1.Discoverable=Boolean(false)")
    );
    // The agent released when the client is next asked.
    while let Some(event) = bluetooth.next(QUIET).expect("next") {
        assert_eq!(event, Event::Changed);
    }
    assert!(!registered(&mock));
}

#[test]
fn an_agent_whose_release_failed_is_released_before_anything_else() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Fail("AuthenticationFailed"));
    let mut bluetooth = opened(&bus);
    // BlueZ refuses the release: the agent stays registered, and is
    // released again before the pairing's end is said.
    mock.control("Refuse", vec![Value::from("Unregister")]);
    bluetooth.pair(&headset()).expect("pairing");
    assert!(bluetooth.next(PATIENCE).is_err());
    assert!(registered(&mock));
    assert!(bluetooth.pending());
    let events = until(&mut bluetooth, |_| true);
    assert!(
        matches!(events.as_slice(), [Event::NotPaired { .. }]),
        "{events:?}"
    );
    assert!(!registered(&mock));
    // What BlueZ holds read once more after the release.
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(!bluetooth.pending());
    // BlueZ unregisters the agent, and the client never hears so: a new
    // pairing releases it before it registers, and finds none.
    mock.control("Refuse", vec![Value::from("Unregistered")]);
    bluetooth.pair(&headset()).expect("pairing");
    assert!(bluetooth.next(PATIENCE).is_err());
    bluetooth.pair(&headset()).expect("pairing");
    let events = until(&mut bluetooth, |event| {
        matches!(event, Event::NotPaired { .. }) && !registered(&mock)
    });
    assert!(events.len() >= 2, "{events:?}");
    let agent_calls: Vec<String> = mock
        .calls()
        .into_iter()
        .filter(|call| call.starts_with("org.bluez.AgentManager1."))
        .map(|call| {
            call.trim_start_matches("org.bluez.AgentManager1.")
                .to_owned()
        })
        .collect();
    assert_eq!(
        agent_calls,
        [
            "RegisterAgent",
            "RequestDefaultAgent",
            "UnregisterAgent",
            "UnregisterAgent",
            "RegisterAgent",
            "RequestDefaultAgent",
            "UnregisterAgent",
            "UnregisterAgent",
            "RegisterAgent",
            "RequestDefaultAgent",
            "UnregisterAgent",
        ]
    );
}

#[test]
fn answers_let_go_in_a_flood_are_told_from_what_bluez_holds_after() {
    // Each long ask's answer sent after more than the connection keeps
    // while a call waits (16 MiB), while the client waits for the power:
    // what BlueZ holds, read again, says how it ended.
    let flooded = |bluetooth: &mut Bluetooth| {
        bluetooth.power(&hci0(), true).expect("powered");
        let events = until(bluetooth, |event| *event != Event::Changed);
        assert_eq!(events.first(), Some(&Event::Changed));
        events.last().cloned().expect("an event")
    };

    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    mock.control("Flood", vec![Value::from(300_u32)]);
    bluetooth.accept().expect("answered");
    assert_eq!(flooded(&mut bluetooth), Event::Paired(headset()));
    assert!(sets(&mock).contains(&"org.bluez.Device1.Trusted=Boolean(true)".to_owned()));
    assert!(!registered(&mock));

    mock.control("Flood", vec![Value::from(300_u32)]);
    bluetooth.connect(&headset()).expect("connecting");
    assert_eq!(flooded(&mut bluetooth), Event::Connected(headset()));

    add(&mock, KEYBOARD, "00:1A:7D:DA:71:14", FAR_AWAY);
    while !bluetooth.objects().devices.contains_key(&path(KEYBOARD)) {
        until(&mut bluetooth, |_| true);
    }
    mock.control("Flood", vec![Value::from(300_u32)]);
    bluetooth.connect(&path(KEYBOARD)).expect("connecting");
    let event = flooded(&mut bluetooth);
    assert!(
        matches!(&event, Event::NotConnected { failure: Failure::Other, said, .. } if said.contains("let go")),
        "{event:?}"
    );
    drop(mock);

    let failing = Mock::start(&bus, Pairing::Fail("AuthenticationFailed"));
    until(&mut bluetooth, |event| *event == Event::Gone);
    until(&mut bluetooth, |event| *event == Event::Changed);
    failing.control("Flood", vec![Value::from(300_u32)]);
    bluetooth.pair(&headset()).expect("pairing");
    let event = flooded(&mut bluetooth);
    assert!(
        matches!(
            &event,
            Event::NotPaired {
                failure: Failure::Other,
                ..
            }
        ),
        "{event:?}"
    );
    assert!(
        failing
            .calls()
            .contains(&"org.bluez.Device1.CancelPairing".to_owned())
    );
}

#[test]
fn a_reading_of_what_bluez_holds_that_failed_is_read_again() {
    let bus = started();
    let mut bluetooth = opened(&bus);
    let mock = Mock::start(&bus, Pairing::Compare(1));
    mock.control("Refuse", vec![Value::from("Objects")]);
    assert!(bluetooth.next(PATIENCE).is_err());
    assert!(bluetooth.pending());
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert!(bluetooth.objects().devices.contains_key(&headset()));
    // A BlueZ that comes back unread, and leaves before it is read again:
    // gone when the reading again finds nobody, before the bus says so.
    drop(mock);
    let again = Mock::start(&bus, Pairing::Compare(1));
    again.control("Refuse", vec![Value::from("Objects")]);
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Gone]);
    assert!(bluetooth.next(PATIENCE).is_err());
    // Gone from the bus -- the mock waits for that -- before the client
    // reads again.
    drop(again);
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Gone]);
    assert!(!bluetooth.present());
    // The bus's word of it, late, says nothing twice.
    assert_eq!(bluetooth.next(QUIET).expect("next"), None);
}

#[test]
fn a_flood_before_the_pairing_is_sent_fails_nothing() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    // Let go while the agent becomes the default, before `Pair` is sent:
    // nothing waited then, and the pairing runs on.
    mock.control(
        "Flood",
        vec![Value::from(300_u32), Value::from("RequestDefaultAgent")],
    );
    bluetooth.pair(&headset()).expect("pairing");
    let events = until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    assert_eq!(events.first(), Some(&Event::Changed), "{events:?}");
    bluetooth.accept().expect("answered");
    let events = until(&mut bluetooth, |event| matches!(event, Event::Paired(_)));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::NotPaired { .. })),
        "{events:?}"
    );
    assert!(
        !mock
            .calls()
            .contains(&"org.bluez.Device1.CancelPairing".to_owned())
    );
}

#[test]
fn a_bond_said_only_after_the_release_is_forgotten_still() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    add(&mock, KEYBOARD, "00:1A:7D:DA:71:14", "Keyboard");
    until(&mut bluetooth, |_| true);
    // The keyboard bonds the moment before BlueZ answers the release: its
    // signal comes after the agent is gone, and the reading after the
    // release finds it.
    mock.control("BondOnRelease", vec![Value::ObjectPath(path(KEYBOARD))]);
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    bluetooth.accept().expect("answered");
    let events = until(&mut bluetooth, |event| matches!(event, Event::Unbidden(_)));
    assert!(events.contains(&Event::Paired(headset())), "{events:?}");
    assert_eq!(events.last(), Some(&Event::Unbidden(path(KEYBOARD))));
    // The person's headset stays, and nothing more is forgotten.
    while bluetooth.next(QUIET).expect("next").is_some() {}
    assert!(!bluetooth.objects().devices.contains_key(&path(KEYBOARD)));
    assert!(bluetooth.objects().devices[&headset()].paired);
    let removed = mock
        .calls()
        .into_iter()
        .filter(|call| call.ends_with(".RemoveDevice"));
    assert_eq!(removed.count(), 1);
}

#[test]
fn a_forged_answer_to_a_waiting_pairing_is_passed_over() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    bluetooth.pair(&headset()).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    let client = mock
        .seen
        .lock()
        .expect("seen")
        .client
        .clone()
        .expect("the client");
    // A stranger answers every serial the client may have sent `Pair`
    // with, as a success.
    let mut stranger = connected(&bus);
    for serial in 1..=64 {
        let forged = Message::method_call("/", "Pair")
            .and_then(|call| call.with_sender(&client))
            .and_then(|call| call.encode(std::num::NonZeroU32::new(serial).expect("a serial")))
            .and_then(|bytes| Message::read(&bytes))
            .and_then(|call| Message::method_return(&call))
            .expect("an answer");
        stranger.send(&forged, PATIENCE).expect("sent");
    }
    // Followed until the stranger's question after them is refused: none
    // says the headset paired.
    let question = Message::method_call(agent::PATH, "Cancel")
        .and_then(|call| call.with_interface(agent::INTERFACE))
        .and_then(|call| call.with_destination(&client))
        .expect("a call");
    let refused = beside(&mut bluetooth, move || stranger.call(&question, PATIENCE));
    assert!(refused.is_err(), "{refused:?}");
    bluetooth.answer_asked(Answer::No).expect("answered");
    let events = until(&mut bluetooth, |event| {
        matches!(event, Event::NotPaired { .. })
    });
    assert!(
        matches!(
            events.as_slice(),
            [Event::NotPaired {
                failure: Failure::Declined,
                ..
            }]
        ),
        "{events:?}"
    );
}

#[test]
fn a_change_refused_part_way_is_read_again_whole() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    mock.control("Garble", Vec::new());
    let refused = bluetooth.next(PATIENCE).expect_err("refused");
    assert!(
        matches!(refused, Error::Model(_)),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(bluetooth.pending());
    // What BlueZ holds, not the half of the change before the refusal.
    assert_eq!(until(&mut bluetooth, |_| true), [Event::Changed]);
    assert_eq!(bluetooth.objects().devices[&headset()].alias, "Headset");
}

#[test]
fn a_stream_of_others_signals_never_holds_the_wait_past_its_time() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    let client = mock
        .seen
        .lock()
        .expect("seen")
        .client
        .clone()
        .expect("the client");
    let mut stranger = connected(&bus);
    let spoofed = Message::signal(
        HEADSET,
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
    )
    .and_then(|signal| signal.with_destination(&client))
    .and_then(|signal| {
        signal.with_body(vec![
            Value::from("org.bluez.Device1"),
            properties(vec![("Paired".to_owned(), Value::from(true))]),
            strings(&[]),
        ])
    })
    .expect("a signal");
    // A signal each millisecond for three times the wait: each wait ends
    // in its time, with a margin for a slow machine, and says nothing.
    let longest = std::thread::scope(|scope| {
        let sending = scope.spawn(move || {
            for _ in 0..3 * QUIET.as_millis() {
                stranger.send(&spoofed, PATIENCE).expect("sent");
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the stranger's pace, the test's subject: a signal each millisecond for three times the wait"
                )]
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let mut longest = Duration::ZERO;
        while !sending.is_finished() {
            let started = std::time::Instant::now();
            assert_eq!(bluetooth.next(QUIET).expect("next"), None);
            longest = longest.max(started.elapsed());
        }
        sending.join().expect("sent");
        longest
    });
    assert!(longest < QUIET * 4, "a wait of {longest:?}");
    assert!(!bluetooth.objects().devices[&headset()].paired);
}

#[test]
fn a_wait_of_no_time_takes_one_message_at_a_time() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    let client = mock
        .seen
        .lock()
        .expect("seen")
        .client
        .clone()
        .expect("the client");
    let mut stranger = connected(&bus);
    let spoofed = Message::signal(
        HEADSET,
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
    )
    .and_then(|signal| signal.with_destination(&client))
    .and_then(|signal| {
        signal.with_body(vec![
            Value::from("org.bluez.Device1"),
            properties(vec![("Paired".to_owned(), Value::from(true))]),
            strings(&[]),
        ])
    })
    .expect("a signal");
    // The bus's own greeting, `NameAcquired`, passed over first.
    assert_eq!(bluetooth.next(QUIET).expect("next"), None);
    for _ in 0..10 {
        stranger.send(&spoofed, PATIENCE).expect("sent");
    }
    // At the client's socket, and BlueZ's change after them, as a
    // program's event loop finds them: the strangers' routed before BlueZ
    // is told; and the change -- routed no later than BlueZ's answer to
    // the test, which came before the second question was asked -- in the
    // client's socket before the client is asked.
    round_trip(&mut stranger);
    add(&mock, KEYBOARD, "00:1A:7D:DA:71:14", "Keyboard");
    round_trip(&mut stranger);
    // As GTK's loop calls it: no wait, and one message each time -- each
    // stranger's passed over -- until BlueZ's change.
    for _ in 0..10 {
        assert_eq!(bluetooth.next(Duration::ZERO).expect("next"), None);
    }
    assert_eq!(
        bluetooth.next(Duration::ZERO).expect("next"),
        Some(Event::Changed)
    );
    assert!(!bluetooth.objects().devices[&headset()].paired);
}

/// A phone the tests add, which asks to pair by itself.
const PHONE: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_16";

/// What the mock's `Ask` of `device` by `method` was answered, the client
/// followed by `follow` meanwhile on this thread.
fn asked_beside(
    mock: &Mock,
    bluetooth: &mut Bluetooth,
    device: &str,
    method: &str,
    follow: impl FnOnce(&mut Bluetooth),
) -> String {
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| {
            mock.control(
                "Ask",
                vec![Value::ObjectPath(path(device)), Value::from(method)],
            );
        });
        follow(bluetooth);
        asking.join().expect("asked");
    });
    mock.seen
        .lock()
        .expect("seen")
        .unsolicited
        .last()
        .cloned()
        .expect("an answer")
}

#[test]
fn a_device_that_asks_while_the_machine_is_visible_pairs_at_the_person_s_word() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    add(&mock, PHONE, "00:1A:7D:DA:71:16", "Phone");
    add(&mock, KEYBOARD, "00:1A:7D:DA:71:14", "Keyboard");
    while !bluetooth.objects().devices.contains_key(&path(KEYBOARD)) {
        until(&mut bluetooth, |_| true);
    }
    bluetooth
        .visible(&hci0(), Duration::from_secs(60))
        .expect("visible");
    assert!(registered(&mock));
    let answered = asked_beside(
        &mock,
        &mut bluetooth,
        PHONE,
        "RequestConfirmation",
        |bluetooth| {
            let asked = until(bluetooth, |event| matches!(event, Event::Asked(_)));
            assert_eq!(
                asked.last(),
                Some(&Event::Asked(Question::Compare {
                    device: path(PHONE),
                    passkey: 1
                }))
            );
            // What changes while the person compares the digits ends
            // nothing: the phone has not paired yet.
            add(&mock, MOUSE, "00:1A:7D:DA:71:15", "Mouse");
            until(bluetooth, |event| *event == Event::Changed);
            assert_eq!(bluetooth.question().map(|_| ()), Some(()));
            bluetooth.accept().expect("answered");
        },
    );
    assert_eq!(answered, "ok");
    until(&mut bluetooth, |event| *event == Event::Paired(path(PHONE)));
    // Trusted, the machine hidden again, and the agent gone: one device
    // per invitation.
    while bluetooth.next(QUIET).expect("next").is_some() {}
    let set = sets(&mock);
    assert!(
        set.contains(&"org.bluez.Device1.Trusted=Boolean(true)".to_owned()),
        "{set:?}"
    );
    assert_eq!(
        set.last().map(String::as_str),
        Some("org.bluez.Adapter1.Discoverable=Boolean(false)")
    );
    assert!(!registered(&mock));
    assert!(bluetooth.objects().devices[&path(PHONE)].paired);
    // A second device that asks now has nobody to ask.
    let answered = asked_beside(&mock, &mut bluetooth, KEYBOARD, "RequestPasskey", |_| {});
    assert_eq!(answered, "no agent");
}

#[test]
fn in_the_invitation_a_pairing_with_nothing_compared_is_refused_and_another_may_ask() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    add(&mock, PHONE, "00:1A:7D:DA:71:16", "Phone");
    bluetooth
        .visible(&hci0(), Duration::from_secs(60))
        .expect("visible");
    while bluetooth.next(QUIET).expect("next").is_some() {}
    beside(&mut bluetooth, || {
        mock.control(
            "Ask",
            vec![
                Value::ObjectPath(path(KEYBOARD)),
                Value::from("RequestAuthorization"),
            ],
        );
    });
    assert_eq!(
        mock.seen.lock().expect("seen").unsolicited,
        ["org.bluez.Error.Rejected"]
    );
    // The person declines the first that asks by digits; the next is
    // theirs to answer still.
    let declined = asked_beside(
        &mock,
        &mut bluetooth,
        KEYBOARD,
        "RequestPasskey",
        |bluetooth| {
            until(bluetooth, |event| matches!(event, Event::Asked(_)));
            bluetooth.answer_asked(Answer::No).expect("answered");
        },
    );
    assert_eq!(declined, "org.bluez.Error.Rejected");
    let answered = asked_beside(
        &mock,
        &mut bluetooth,
        PHONE,
        "RequestPasskey",
        |bluetooth| {
            until(bluetooth, |event| matches!(event, Event::Asked(_)));
            bluetooth
                .answer_asked(Answer::Passkey(123_456))
                .expect("answered");
        },
    );
    assert_eq!(answered, "123456");
    until(&mut bluetooth, |event| *event == Event::Paired(path(PHONE)));
}

#[test]
fn a_device_the_person_pairs_while_the_machine_is_visible_leaves_the_invitation_standing() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    add(&mock, PHONE, "00:1A:7D:DA:71:16", "Phone");
    while !bluetooth.objects().devices.contains_key(&path(PHONE)) {
        until(&mut bluetooth, |_| true);
    }
    bluetooth
        .visible(&hci0(), Duration::from_secs(60))
        .expect("visible");
    // The agent the invitation registered pairs the headset too.
    bluetooth.pair(&path(HEADSET)).expect("pairing");
    until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
    bluetooth.accept().expect("answered");
    until(&mut bluetooth, |event| {
        *event == Event::Paired(path(HEADSET))
    });
    while bluetooth.next(QUIET).expect("next").is_some() {}
    assert_eq!(
        mock.calls()
            .iter()
            .filter(|call| *call == "org.bluez.AgentManager1.RegisterAgent")
            .count(),
        1
    );
    // Still registered, and the phone still invited.
    assert!(registered(&mock));
    let answered = asked_beside(
        &mock,
        &mut bluetooth,
        PHONE,
        "RequestConfirmation",
        |bluetooth| {
            until(bluetooth, |event| matches!(event, Event::Asked(_)));
            bluetooth.accept().expect("answered");
        },
    );
    assert_eq!(answered, "ok");
    until(&mut bluetooth, |event| *event == Event::Paired(path(PHONE)));
}

#[test]
fn a_device_paired_already_that_asks_in_the_invitation_is_refused_unseen() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    add(&mock, PHONE, "00:1A:7D:DA:71:16", "Phone");
    mock.control("Bond", vec![Value::ObjectPath(path(PHONE))]);
    while !bluetooth
        .objects()
        .devices
        .get(&path(PHONE))
        .is_some_and(|phone| phone.paired)
    {
        until(&mut bluetooth, |_| true);
    }
    bluetooth
        .visible(&hci0(), Duration::from_secs(60))
        .expect("visible");
    while bluetooth.next(QUIET).expect("next").is_some() {}
    // Its bond is the person's already: one that asks to replace it is
    // forgotten first.
    beside(&mut bluetooth, || {
        mock.control(
            "Ask",
            vec![
                Value::ObjectPath(path(PHONE)),
                Value::from("RequestConfirmation"),
            ],
        );
    });
    assert_eq!(
        mock.seen
            .lock()
            .expect("seen")
            .unsolicited
            .last()
            .map(String::as_str),
        Some("org.bluez.Error.Rejected")
    );
    assert_eq!(bluetooth.question(), None);
    assert!(registered(&mock));
}

#[test]
fn a_device_whose_pairing_fails_after_the_person_answered_is_said_not_paired_when_the_invitation_ends()
 {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    add(&mock, PHONE, "00:1A:7D:DA:71:16", "Phone");
    bluetooth
        .visible(&hci0(), Duration::from_secs(60))
        .expect("visible");
    while bluetooth.next(QUIET).expect("next").is_some() {}
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| {
            mock.control(
                "Ask",
                vec![
                    Value::ObjectPath(path(PHONE)),
                    Value::from("RequestConfirmation"),
                    Value::from("fails"),
                ],
            );
        });
        until(&mut bluetooth, |event| matches!(event, Event::Asked(_)));
        bluetooth.accept().expect("answered");
        asking.join().expect("asked");
    });
    while bluetooth.next(QUIET).expect("next").is_some() {}
    bluetooth.hide(&hci0()).expect("hidden");
    assert_eq!(
        bluetooth.next(QUIET).expect("next"),
        Some(Event::NotPaired {
            device: path(PHONE),
            failure: Failure::Cancelled,
            said: "the invitation ended before the device paired".to_owned(),
        })
    );
}

#[test]
fn the_invitation_ends_when_its_time_is_up_or_bluez_hides_the_machine() {
    let bus = started();
    let mock = Mock::start(&bus, Pairing::Compare(1));
    let mut bluetooth = opened(&bus);
    // Its time up: the agent goes, though BlueZ said nothing. Its time is
    // counted from before it is made: the invitation's clock starts inside
    // `visible`, so a start taken after the call could see it end early.
    let started = std::time::Instant::now();
    bluetooth
        .visible(&hci0(), Duration::from_secs(1))
        .expect("visible");
    while registered(&mock) {
        assert!(
            started.elapsed() < PATIENCE,
            "the invitation outlived its time"
        );
        bluetooth.next(QUIET).expect("next");
    }
    assert!(started.elapsed() >= Duration::from_secs(1));
    let answered = asked_beside(&mock, &mut bluetooth, PHONE, "RequestPasskey", |_| {});
    assert_eq!(answered, "no agent");
    // BlueZ hiding the machine, its own time up: the same.
    bluetooth
        .visible(&hci0(), Duration::from_secs(60))
        .expect("visible");
    while !bluetooth.objects().adapters[&hci0()].discoverable {
        until(&mut bluetooth, |_| true);
    }
    mock.control("Hide", Vec::new());
    let started = std::time::Instant::now();
    while registered(&mock) {
        assert!(
            started.elapsed() < PATIENCE,
            "the invitation outlived BlueZ's word"
        );
        bluetooth.next(QUIET).expect("next");
    }
    // And a visibility BlueZ refuses opens none.
    mock.control("Refuse", vec![Value::from("Discoverable")]);
    assert!(bluetooth.visible(&hci0(), Duration::from_secs(60)).is_err());
    while bluetooth.next(QUIET).expect("next").is_some() {}
    assert!(!registered(&mock));
}
