// SPDX-License-Identifier: Apache-2.0

//! A device the client implements, exported through the daemon's
//! `client-device` factory as libpipewire's `pw_core_export` exports one:
//! against a daemon of the test's own (`common::fake`), what the export
//! and the device's answers write, as the client device module's
//! `protocol-native.c` writes them, the calls made of it handed on naming
//! its global, and each way the daemon can refuse or fail the export,
//! which PipeWire's own daemon is never made to do; and against PipeWire's
//! own daemon (`common::daemon`, whose configuration holds the
//! `client-device` factory, `libpipewire-module-client-device`, which
//! WirePlumber exports the devices it hosts through), a device exported,
//! seen as a global of the daemon's, and enumerated and set by another
//! client, the calls answered by the exporting client.

mod common;

use std::time::{Duration, Instant};

use atomos_pipewire::client_device::{SpaDeviceEvent, SpaDeviceInfo, SpaDeviceMethod};
use atomos_pipewire::connection::{Connection, Error, Exported};
use atomos_pipewire::message::{Footer, Message};
use atomos_pipewire::param::ParamId;
use atomos_pipewire::pod::{Object, Property, Value};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::{Event, Interface, ParamInfo};
use atomos_pipewire::scripted::{Peer, dictionary, event, refusal_of, string, word};
use atomos_testkit::timeout::Timeout;

use common::daemon::{Daemon, MANAGER, text};
use common::fake::{ANSWER, Fake, graph};

/// The properties a test's device is made with.
fn card_properties() -> Properties {
    Properties::new().with(text("device.name"), text("atomos-test-card"))
}

/// A test's device's first information: a property, and its profiles to
/// read and its profile to read and write (`SPA_PARAM_INFO_READ`,
/// `SPA_PARAM_INFO_READWRITE`).
fn card_information() -> SpaDeviceInfo {
    SpaDeviceInfo {
        properties: Some(Properties::new().with(text("device.description"), text("Card"))),
        params: Some(vec![
            ParamInfo {
                id: ParamId::EnumProfile.number(),
                flags: 0b010,
            },
            ParamInfo {
                id: ParamId::Profile.number(),
                flags: 0b110,
            },
        ]),
    }
}

/// A profile of the index `index`, as the parameter `id`: an object of
/// `SPA_TYPE_OBJECT_ParamProfile`.
fn profile_of(id: u32, index: i32) -> Object {
    Object {
        kind: 0x4_0007,
        id,
        properties: vec![Property {
            key: 1,
            flags: 0,
            value: Value::Int(index),
        }],
    }
}

/// The daemon's side of an export to the proxy `new_id`: its
/// `CreateObject` read and its sync answered, then its first information
/// read, held to [`card_information`] as `device_marshal_info` writes it.
fn card_exported(peer: &mut Peer, new_id: u32) {
    assert_eq!(
        peer.method(0, 6),
        vec![
            string("client-device"),
            string("Spa:Pointer:Interface:Device"),
            Value::Int(0),
            dictionary(&[("device.name", "atomos-test-card")]),
            Value::Int(word(new_id)),
        ],
        "CreateObject, of SPA_VERSION_DEVICE"
    );
    peer.synchronise(Footer::default());
    assert_eq!(
        peer.method(new_id, 0),
        vec![Value::Struct(vec![
            Value::Long(0b110),
            Value::Long(0),
            Value::Int(1),
            string("device.description"),
            string("Card"),
            Value::Int(2),
            Value::Id(ParamId::EnumProfile.number()),
            Value::Int(0b010),
            Value::Id(ParamId::Profile.number()),
            Value::Int(0b110),
        ])],
        "Info, its properties and its parameters changed"
    );
}

/// `Core::BoundProps` of the proxy `id`, the global `global`.
fn card_bound(id: u32, global: u32) -> Message {
    event(
        0,
        8,
        vec![
            Value::Int(word(id)),
            Value::Int(word(global)),
            dictionary(&[]),
        ],
    )
}

/// The device of a test exported through `connection`.
fn card_of(connection: &mut Connection, within: Duration) -> Result<Exported, Error> {
    connection.export_device(&card_properties(), &card_information(), within)
}

/// The next `count` calls of exported devices `connection` reads, in
/// their order; what else comes passed over.
fn calls_next(connection: &mut Connection, count: usize) -> Vec<Event> {
    let mut calls = Vec::new();
    while calls.len() < count {
        let event = connection
            .receive(ANSWER)
            .expect("received")
            .expect("a call came in time");
        if matches!(event, Event::DeviceCall { .. } | Event::Unreadable { .. }) {
            calls.push(event);
        }
    }
    calls
}

/// The daemon's side of a device exported and called: calls before its
/// global is said -- as the daemon applies the device's `device.param.*`
/// properties, one the client cannot read among them --, then a client's
/// enumeration as `impl-device.c` hands it on, its answers read as the
/// client device module's `protocol-native.c` reads them, and the device
/// let go of.
fn card_called(peer: &mut Peer) {
    peer.welcome(&graph());
    card_exported(peer, 3);
    peer.send(&event(
        3,
        3,
        vec![Value::Id(9), Value::Int(0), Value::Object(profile_of(9, 1))],
    ));
    peer.send(&event(3, 9, Vec::new()));
    peer.send(&card_bound(3, 50));
    peer.synchronise(Footer::default());
    peer.send(&event(
        3,
        2,
        vec![
            Value::Int(0x4000_0010),
            Value::Id(8),
            Value::Int(0),
            Value::Int(-1),
            Value::None,
        ],
    ));
    peer.send(&event(3, 1, vec![Value::Int(0x4000_0011)]));
    assert_eq!(
        peer.method(3, 1),
        vec![
            Value::Int(0x4000_0010),
            Value::Int(0),
            Value::Id(1),
            Value::Id(8),
            Value::Int(0),
            Value::Int(1),
            Value::Object(profile_of(8, 0)),
        ],
        "Result of SPA_RESULT_TYPE_DEVICE_PARAMS"
    );
    assert_eq!(
        peer.method(3, 1),
        vec![Value::Int(0x4000_0011), Value::Int(0), Value::Id(0)],
        "Result of the sync"
    );
    peer.synchronise(Footer::default());
    assert_eq!(peer.method(0, 7), vec![Value::Int(3)], "let go of");
    assert!(peer.closed());
}

/// Verifies: REQ-PIPEWIRE-19. Technique: scenario. Oracle: specification.
#[test]
fn a_device_is_exported_by_its_information_and_answers_the_calls_made_of_it() {
    let fake = Fake::serve(card_called);
    let mut connection = fake.opened();
    let device = card_of(&mut connection, ANSWER).expect("exported");
    assert_eq!(device.global(), 50);
    assert_eq!(
        calls_next(&mut connection, 4),
        [
            // Before the global was said, naming it.
            Event::DeviceCall {
                device: 50,
                method: SpaDeviceMethod::SetParam {
                    id: 9,
                    flags: 0,
                    param: Value::Object(profile_of(9, 1)),
                },
            },
            Event::Unreadable {
                object: 50,
                interface: Interface::SpaDevice,
                opcode: 9,
            },
            // A client's enumeration.
            Event::DeviceCall {
                device: 50,
                method: SpaDeviceMethod::EnumParams {
                    sequence: 0x4000_0010,
                    id: 8,
                    index: 0,
                    count: u32::MAX,
                    filter: None,
                },
            },
            Event::DeviceCall {
                device: 50,
                method: SpaDeviceMethod::Sync {
                    sequence: 0x4000_0011,
                },
            },
        ]
    );
    connection
        .emit(
            &device,
            &[
                SpaDeviceEvent::Param {
                    sequence: 0x4000_0010,
                    id: 8,
                    index: 0,
                    next: 1,
                    param: profile_of(8, 0),
                },
                SpaDeviceEvent::Done {
                    sequence: 0x4000_0011,
                },
            ],
            ANSWER,
        )
        .expect("answered");
    connection.release(device, ANSWER).expect("released");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-19. Technique: fault-injection. Oracle: specification.
#[test]
fn a_device_whose_information_or_factory_the_daemon_refuses_is_the_export_s_error() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        // The information refused, as `resource-device.c` refuses one it
        // cannot read: the device let go of.
        peer.method(0, 6);
        peer.synchronise(Footer::default());
        let information = peer.message();
        assert_eq!((information.id, information.opcode), (3, 0));
        let sync = peer.method(0, 2);
        peer.send(&refusal_of(3, information.sequence, -22, "invalid info"));
        peer.send(&event(0, 1, vec![Value::Int(0), sync[1].clone()]));
        assert_eq!(peer.method(0, 7), vec![Value::Int(3)], "let go of");
        // No `client-device` factory: as `impl-core.c` answers, and no
        // information written.
        let create = peer.message();
        assert_eq!((create.id, create.opcode), (0, 6));
        let sync = peer.method(0, 2);
        peer.send(&refusal_of(4, create.sequence, -2, "unknown factory"));
        peer.send(&event(0, 4, vec![Value::Int(4)]));
        peer.send(&event(0, 1, vec![Value::Int(0), sync[1].clone()]));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let unread = card_of(&mut connection, ANSWER);
    assert!(
        matches!(&unread, Err(Error::Refused { refusal }) if refusal.result == -22 && refusal.id == 3),
        "{unread:?}"
    );
    let unmade = card_of(&mut connection, ANSWER);
    assert!(
        matches!(&unmade, Err(Error::Refused { refusal }) if refusal.result == -2 && refusal.id == 4),
        "{unmade:?}"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-19. Technique: fault-injection. Oracle: specification.
#[test]
fn a_device_of_no_global_is_let_go_of_and_one_gone_before_its_sync_is_gone() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        card_exported(peer, 3);
        peer.send(&card_bound(3, u32::MAX));
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(0, 7), vec![Value::Int(3)], "let go of");
        card_exported(peer, 4);
        peer.send(&card_bound(4, 51));
        peer.send(&event(0, 4, vec![Value::Int(4)]));
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let unbound = card_of(&mut connection, ANSWER);
    assert!(
        matches!(&unbound, Err(Error::Unbound { factory }) if *factory == text("client-device")),
        "{unbound:?}"
    );
    let gone = card_of(&mut connection, ANSWER);
    assert!(
        matches!(&gone, Err(Error::Withdrawn { factory }) if *factory == text("client-device")),
        "{gone:?}"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8, REQ-PIPEWIRE-19. Technique: fault-injection. Oracle: specification.
#[test]
fn a_device_whose_information_is_not_answered_in_time_is_let_go_of() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        card_exported(peer, 3);
        // Its sync never answered: the client's wait ends at its bound,
        // and the device, made all the same, is let go of.
        peer.method(0, 2);
        assert_eq!(peer.method(0, 7), vec![Value::Int(3)], "let go of");
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let within = Duration::from_millis(200);
    let late = card_of(&mut connection, within);
    assert!(
        matches!(late, Err(Error::TimedOut(waited)) if waited == within),
        "{late:?}"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8, REQ-PIPEWIRE-19. Technique: fault-injection. Oracle: specification.
#[test]
fn a_device_whose_daemon_closes_before_answering_its_information_fails_as_the_connection_does() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        // Its information read, then the daemon gone.
        card_exported(peer, 3);
    });
    let mut connection = fake.opened();
    let closed = card_of(&mut connection, ANSWER);
    assert!(matches!(closed, Err(Error::Closed)), "{closed:?}");
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-19. Technique: partition. Oracle: specification.
#[test]
fn an_answer_the_daemon_refuses_or_one_through_a_device_gone_is_the_call_s_error() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        card_exported(peer, 3);
        peer.send(&card_bound(3, 50));
        peer.synchronise(Footer::default());
        // The second of two answers refused.
        assert_eq!(peer.method(3, 1)[0], Value::Int(5));
        let refused = peer.message();
        assert_eq!((refused.id, refused.opcode), (3, 1));
        let sync = peer.method(0, 2);
        peer.send(&refusal_of(3, refused.sequence, -22, "invalid result"));
        peer.send(&event(0, 1, vec![Value::Int(0), sync[1].clone()]));
        // The device's object gone: its id given back.
        peer.send(&event(0, 4, vec![Value::Int(3)]));
        peer.synchronise(Footer::default());
        assert!(peer.closed(), "nothing sent through the device gone");
    });
    let mut connection = fake.opened();
    let device = card_of(&mut connection, ANSWER).expect("exported");
    let answers = [
        SpaDeviceEvent::Done { sequence: 5 },
        SpaDeviceEvent::Done { sequence: 6 },
    ];
    let refused = connection.emit(&device, &answers, ANSWER);
    assert!(
        matches!(&refused, Err(Error::Refused { refusal }) if refusal.result == -22),
        "{refused:?}"
    );
    connection.roundtrip(ANSWER).expect("synchronised");
    let gone = connection.emit(&device, &answers, ANSWER);
    assert!(matches!(gone, Err(Error::Gone { global: 50 })), "{gone:?}");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-10, REQ-PIPEWIRE-19. Technique: partition. Oracle: specification.
#[test]
fn a_device_the_client_implements_is_exported_never_made_as_an_object() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        assert!(peer.closed(), "nothing was sent");
    });
    let mut connection = fake.opened();
    let refused = connection.create_object(
        &text("client-device"),
        Interface::SpaDevice,
        &card_properties(),
        ANSWER,
    );
    assert!(
        matches!(
            &refused,
            Err(Error::Unmade {
                interface: "Spa:Pointer:Interface:Device"
            })
        ),
        "{refused:?}"
    );
    drop(connection);
    fake.ended();
}

/// A call's `error`, said with what `daemon` logged, ending the test.
fn card_failed(daemon: &Daemon, error: &Error) -> ! {
    panic!(
        "{}; the daemon said: {}",
        atomos_error::said(error),
        daemon.log()
    )
}

/// `connection`'s events read until `wanted` holds of its registry -- each
/// read waits for the daemon's next event, an answer's timeout at most --
/// and the daemon's log said where it does not come.
fn card_until(
    daemon: &Daemon,
    connection: &mut Connection,
    what: &str,
    wanted: impl Fn(&Connection) -> bool,
) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !wanted(connection) {
        assert!(
            Instant::now() < deadline,
            "{what} did not come in time; the daemon said: {}",
            daemon.log()
        );
        connection
            .receive(Timeout::Answer.duration())
            .unwrap_or_else(|error| card_failed(daemon, &error));
    }
}

/// The calls the daemon makes of `device` for another client's
/// enumeration and setting, each answered through `exporter`
/// ([`card_answer`]) until two syncs are: the calls, in order.
fn card_answered(
    daemon: &Daemon,
    exporter: &mut Connection,
    device: &Exported,
) -> Vec<SpaDeviceMethod> {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut calls = Vec::new();
    let mut syncs = 0;
    while syncs < 2 {
        assert!(
            Instant::now() < deadline,
            "the calls {calls:?} only came in time; the daemon said: {}",
            daemon.log()
        );
        let event = exporter
            .receive(Timeout::Answer.duration())
            .unwrap_or_else(|error| card_failed(daemon, &error));
        if let Some(Event::DeviceCall {
            device: global,
            method,
        }) = event
        {
            assert_eq!(global, device.global());
            card_answer(exporter, device, &method, &mut syncs)
                .unwrap_or_else(|error| card_failed(daemon, &error));
            calls.push(method);
        }
    }
    calls
}

/// `method`'s answers written through `exporter` as a device of SPA's
/// answers it -- two values of each parameter enumerated, a sync's `Done`,
/// a setting nothing -- `syncs` counting the syncs answered.
fn card_answer(
    exporter: &mut Connection,
    device: &Exported,
    method: &SpaDeviceMethod,
    syncs: &mut usize,
) -> Result<(), Error> {
    let answers = match method {
        SpaDeviceMethod::EnumParams { sequence, id, .. } => (0..2)
            .map(|index| SpaDeviceEvent::Param {
                sequence: *sequence,
                id: *id,
                index,
                next: index + 1,
                param: profile_of(*id, i32::try_from(index).expect("small")),
            })
            .collect(),
        SpaDeviceMethod::Sync { sequence } => {
            *syncs += 1;
            vec![SpaDeviceEvent::Done {
                sequence: *sequence,
            }]
        }
        SpaDeviceMethod::SetParam { .. } => Vec::new(),
    };
    exporter.emit(device, &answers, Timeout::Answer.duration())
}

/// The global `global` of the device `exporter` exported, as `asker` sees
/// it once it comes, held to be a device's made by the daemon's
/// `client-device` factory for the exporting client, of the properties
/// it was made with.
fn card_seen(daemon: &Daemon, exporter: &Connection, asker: &mut Connection, global: u32) {
    let factory = exporter
        .registry()
        .of(Interface::Factory)
        .find(|global| global.properties.get("factory.name") == Some(&text("client-device")))
        .map_or_else(
            || {
                panic!(
                    "the daemon's client-device factory; it said: {}",
                    daemon.log()
                )
            },
            |global| global.id,
        );
    card_until(daemon, asker, "the device's global", |connection| {
        connection.registry().get(global).is_some()
    });
    let seen = asker.registry().get(global).cloned().expect("seen");
    assert_eq!(seen.interface(), Some(Interface::Device), "{seen:?}");
    assert_eq!(
        seen.properties.get("factory.id"),
        Some(&text(&factory.to_string())),
        "made by the daemon's client-device factory: {seen:?}"
    );
    assert_eq!(
        seen.properties.get("client.id"),
        exporter
            .client()
            .map(|client| text(&client.to_string()))
            .as_ref(),
        "the exporting client's: {seen:?}"
    );
    assert_eq!(
        seen.properties.get("device.name"),
        Some(&text("atomos-test-card")),
        "{seen:?}"
    );
}

/// Verifies: REQ-PIPEWIRE-19. Technique: scenario. Oracle: observation.
#[test]
fn a_device_exported_is_the_daemon_s_global_and_answers_another_client_s_calls() {
    let daemon = Daemon::started();
    let mut exporter = daemon.client(MANAGER, "atomos-test-exporter");
    let mut asker = daemon.client(MANAGER, "atomos-test-asker");
    // Control: no device yet.
    assert_eq!(asker.registry().of(Interface::Device).count(), 0);
    let device = card_of(&mut exporter, Timeout::Answer.duration())
        .unwrap_or_else(|error| card_failed(&daemon, &error));
    let global = device.global();
    card_seen(&daemon, &exporter, &mut asker, global);
    let proxy = asker
        .bind_object(global, Timeout::Answer.duration())
        .unwrap_or_else(|error| card_failed(&daemon, &error));
    let chosen = Value::Object(profile_of(ParamId::Profile.number(), 1));
    let (values, calls) = std::thread::scope(|scope| {
        let answering = scope.spawn(|| card_answered(&daemon, &mut exporter, &device));
        let values = asker
            .enum_params(
                &proxy,
                ParamId::EnumProfile.number(),
                Timeout::Answer.duration(),
            )
            .unwrap_or_else(|error| card_failed(&daemon, &error));
        asker
            .set_param(
                &proxy,
                ParamId::Profile.number(),
                &chosen,
                Timeout::Answer.duration(),
            )
            .unwrap_or_else(|error| card_failed(&daemon, &error));
        (values, answering.join().expect("the exporter answered"))
    });
    assert_eq!(
        values
            .iter()
            .map(|param| (param.object, param.index, &param.param))
            .collect::<Vec<_>>(),
        [
            (
                global,
                0,
                &Value::Object(profile_of(ParamId::EnumProfile.number(), 0))
            ),
            (
                global,
                1,
                &Value::Object(profile_of(ParamId::EnumProfile.number(), 1))
            ),
        ],
        "the exporter's answers, handed to the asking client"
    );
    let [
        SpaDeviceMethod::EnumParams {
            id,
            index: 0,
            count: u32::MAX,
            filter: None,
            ..
        },
        SpaDeviceMethod::Sync { .. },
        SpaDeviceMethod::SetParam {
            id: set,
            flags: 0,
            param,
        },
        SpaDeviceMethod::Sync { .. },
    ] = calls.as_slice()
    else {
        panic!("{calls:?}")
    };
    assert_eq!(
        (*id, *set, param),
        (
            ParamId::EnumProfile.number(),
            ParamId::Profile.number(),
            &chosen
        )
    );
    exporter
        .release(device, Timeout::Answer.duration())
        .unwrap_or_else(|error| card_failed(&daemon, &error));
    card_until(
        &daemon,
        &mut asker,
        "the device gone with its proxy",
        |connection| connection.registry().get(global).is_none(),
    );
}
