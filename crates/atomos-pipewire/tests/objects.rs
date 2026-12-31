// SPDX-License-Identifier: Apache-2.0

//! Objects made in the daemon through its factories, against a daemon of
//! the test's own (`common::fake`) that answers by script: what each call
//! writes, as `protocol-native.c` and `module-metadata/protocol-native.c`
//! write it, the global a made object is told by its `Core::BoundProps`,
//! and each way the daemon can refuse or fail a call -- a refusal, an
//! object bound to no global, an object gone before its sync, a close --
//! which PipeWire's own daemon is never made to do.

mod common;

use std::time::Duration;

use atomos_pipewire::connection::{Connection, Error};
use atomos_pipewire::message::{Footer, Message};
use atomos_pipewire::param::{NodeCommand, ParamId};
use atomos_pipewire::pod::{Elements, Value};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::{Event, Interface, Param};
use atomos_pipewire::scripted::{Peer, dictionary, event, global, refusal_of, string, word};

use common::daemon::text;
use common::fake::{ANSWER, Fake, graph};

/// The properties a test's factory is told.
fn told() -> Properties {
    Properties::new().with(text("factory.name"), text("api.alsa.enum.udev"))
}

/// The daemon's side of a `CreateObject` of `factory` and `interface` to
/// the proxy `new_id`, answered by its `BoundProps` naming `global`, and
/// the sync after it.
fn made(peer: &mut Peer, factory: &str, interface: &str, new_id: u32, global: u32) {
    let fields = peer.method(0, 6);
    assert_eq!(
        fields,
        vec![
            string(factory),
            string(interface),
            Value::Int(3),
            dictionary(&[("factory.name", "api.alsa.enum.udev")]),
            Value::Int(word(new_id)),
        ]
    );
    peer.send(&event(
        0,
        8,
        vec![
            Value::Int(word(new_id)),
            Value::Int(word(global)),
            dictionary(&[]),
        ],
    ));
    peer.synchronise(Footer::default());
}

/// `Param` of the proxy `id` answering `sequence`, its value `value`.
fn param(id: u32, sequence: i32, index: i32, value: Value) -> Message {
    event(
        id,
        1,
        vec![
            Value::Int(sequence),
            Value::Id(8),
            Value::Int(index),
            Value::Int(index + 1),
            value,
        ],
    )
}

/// Every event `connection` holds, read.
fn drained(connection: &mut Connection) -> Vec<Event> {
    let mut events = Vec::new();
    while let Some(event) = connection
        .receive(std::time::Duration::ZERO)
        .expect("received")
    {
        events.push(event);
    }
    events
}

/// `connection`'s events read until the stream breaks.
fn drained_until_broken(connection: &mut Connection) {
    loop {
        match connection.receive(ANSWER) {
            Ok(Some(_)) => {}
            Ok(None) => panic!("the stream did not break"),
            Err(error) => {
                assert!(
                    matches!(error, Error::Event(_)),
                    "{}",
                    atomos_error::said(&error)
                );
                return;
            }
        }
    }
}

/// Verifies: REQ-PIPEWIRE-10, REQ-PIPEWIRE-11. Technique: scenario. Oracle: specification.
#[test]
fn a_device_made_is_its_bound_global_and_its_parameters_are_enumerated_set_and_subscribed() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        made(
            peer,
            "spa-device-factory",
            "PipeWire:Interface:Device",
            3,
            50,
        );
        // EnumParams of the device: two values of its sequence, one of
        // another the call leaves for the caller.
        let enumerated = peer.method(3, 2);
        let Value::Int(asked) = enumerated[0] else {
            panic!("{enumerated:?}")
        };
        assert_eq!(asked & 0x4000_0000, 0x4000_0000, "SPA's asynchronous bit");
        assert_eq!(
            enumerated[1..],
            [Value::Id(8), Value::Int(0), Value::Int(0), Value::None]
        );
        peer.send(&param(3, asked, 0, Value::Int(10)));
        peer.send(&param(3, 7, 0, Value::Int(99)));
        peer.send(&param(3, asked, 1, Value::Int(11)));
        peer.synchronise(Footer::default());
        assert_eq!(
            peer.method(3, 3),
            vec![Value::Id(9), Value::Int(0), Value::Int(3)]
        );
        peer.synchronise(Footer::default());
        assert_eq!(
            peer.method(3, 1),
            vec![Value::Array(Elements::Id(vec![9, 13]))]
        );
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(0, 7), vec![Value::Int(3)], "let go of");
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    drained(&mut connection);
    let device = connection
        .create_object(
            &text("spa-device-factory"),
            Interface::Device,
            &told(),
            ANSWER,
        )
        .expect("made");
    assert_eq!(
        (device.global(), device.interface()),
        (50, Interface::Device)
    );
    let values = connection
        .enum_params(&device, ParamId::EnumProfile.number(), ANSWER)
        .expect("enumerated");
    assert_eq!(
        values.iter().map(|param| &param.param).collect::<Vec<_>>(),
        [&Value::Int(10), &Value::Int(11)]
    );
    assert!(values.iter().all(|param: &Param| param.object == 50));
    assert!(
        matches!(drained(&mut connection).as_slice(), [Event::Param(other)] if other.sequence == 7),
        "a value of another sequence is the caller's"
    );
    connection
        .set_param(&device, ParamId::Profile.number(), &Value::Int(3), ANSWER)
        .expect("set");
    connection
        .subscribe_params(
            &device,
            &[ParamId::Profile.number(), ParamId::Route.number()],
            ANSWER,
        )
        .expect("subscribed");
    connection.release(device, ANSWER).expect("released");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-10, REQ-PIPEWIRE-11, REQ-PIPEWIRE-12. Technique: scenario. Oracle: specification.
#[test]
fn a_node_made_and_a_metadata_object_bound_take_their_commands_volumes_and_keys() {
    let fake = Fake::serve(|peer| {
        let mut globals = graph();
        globals.push(global(
            52,
            "PipeWire:Interface:Metadata",
            &[("metadata.name", "default")],
        ));
        peer.welcome(&globals);
        made(peer, "adapter", "PipeWire:Interface:Node", 3, 51);
        assert_eq!(
            peer.method(2, 1),
            vec![
                Value::Int(52),
                string("PipeWire:Interface:Metadata"),
                Value::Int(3),
                Value::Int(4)
            ]
        );
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(3, 4), vec![NodeCommand::Suspend.value()]);
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(3, 3)[0], Value::Id(ParamId::Props.number()));
        peer.synchronise(Footer::default());
        let key = string("default.audio.sink");
        assert_eq!(
            peer.method(4, 1),
            vec![
                Value::Int(0),
                key.clone(),
                string("Spa:String:JSON"),
                string("{\"name\":\"a\"}"),
            ]
        );
        peer.synchronise(Footer::default());
        assert_eq!(
            peer.method(4, 1),
            vec![Value::Int(0), key, Value::None, Value::None]
        );
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(4, 2), vec![Value::None]);
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(2, 2), vec![Value::Int(52)], "Registry::Destroy");
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let node = connection
        .create_object(&text("adapter"), Interface::Node, &told(), ANSWER)
        .expect("made");
    assert_eq!((node.global(), node.interface()), (51, Interface::Node));
    let metadata = connection.bind_object(52, ANSWER).expect("bound");
    assert_eq!(metadata.interface(), Interface::Metadata);
    connection
        .send_command(&node, &NodeCommand::Suspend.value(), ANSWER)
        .expect("sent");
    connection
        .set_param(&node, ParamId::Props.number(), &Value::Int(0), ANSWER)
        .expect("set");
    let key = text("default.audio.sink");
    connection
        .set_metadata(
            &metadata,
            0,
            &key,
            Some((&text("Spa:String:JSON"), &text("{\"name\":\"a\"}"))),
            ANSWER,
        )
        .expect("set");
    connection
        .set_metadata(&metadata, 0, &key, None, ANSWER)
        .expect("taken away");
    connection
        .clear_metadata(&metadata, ANSWER)
        .expect("cleared");
    connection.destroy_global(52, ANSWER).expect("destroyed");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-11, REQ-PIPEWIRE-12. Technique: decision-table. Oracle: specification.
#[test]
fn a_method_an_object_s_interface_has_not_is_refused_before_anything_is_sent() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        made(
            peer,
            "spa-device-factory",
            "PipeWire:Interface:Device",
            3,
            50,
        );
        made(peer, "link-factory", "PipeWire:Interface:Link", 4, 51);
        assert!(peer.closed(), "nothing more was sent");
    });
    let mut connection = fake.opened();
    let device = connection
        .create_object(
            &text("spa-device-factory"),
            Interface::Device,
            &told(),
            ANSWER,
        )
        .expect("made");
    let link = connection
        .create_object(&text("link-factory"), Interface::Link, &told(), ANSWER)
        .expect("made");
    let refused = |result: Result<(), Error>, word: &str| {
        assert!(
            matches!(&result, Err(Error::Interface { interface, .. }) if *interface == word),
            "{result:?}"
        );
    };
    refused(
        connection.send_command(&device, &NodeCommand::Start.value(), ANSWER),
        "node",
    );
    refused(
        connection.set_param(&link, 9, &Value::None, ANSWER),
        "node or device",
    );
    refused(
        connection.subscribe_params(&link, &[9], ANSWER),
        "node or device",
    );
    refused(
        connection.set_metadata(&device, 0, &text("key"), None, ANSWER),
        "metadata",
    );
    refused(connection.clear_metadata(&link, ANSWER), "metadata");
    refused(
        connection.enum_params(&link, 9, ANSWER).map(drop),
        "node, port or device",
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-10. Technique: state-transition. Oracle: specification.
#[test]
fn a_made_object_the_daemon_refuses_is_the_call_s_error_and_its_id_given_out_once_given_back() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        let create = peer.message();
        assert_eq!((create.id, create.opcode), (0, 6));
        let sync = peer.method(0, 2);
        // As `impl-core.c` answers an unknown factory: the error of the
        // new id, and the id given back.
        peer.send(&refusal_of(3, create.sequence, -2, "refused"));
        peer.send(&event(0, 4, vec![Value::Int(3)]));
        peer.send(&event(0, 1, sync));
        made(
            peer,
            "spa-device-factory",
            "PipeWire:Interface:Device",
            3,
            50,
        );
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let refused =
        connection.create_object(&text("no-such-factory"), Interface::Device, &told(), ANSWER);
    assert!(
        matches!(&refused, Err(Error::Refused { refusal }) if refusal.result == -2 && refusal.id == 3),
        "{refused:?}"
    );
    let device = connection
        .create_object(
            &text("spa-device-factory"),
            Interface::Device,
            &told(),
            ANSWER,
        )
        .expect("made, its id given out again");
    assert_eq!(device.global(), 50);
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-10. Technique: fault-injection. Oracle: specification.
#[test]
fn a_made_object_of_no_global_is_let_go_of_and_one_gone_before_its_sync_is_gone() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        // No BoundProps: the object is let go of.
        assert_eq!(peer.method(0, 6)[4], Value::Int(3));
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(0, 7), vec![Value::Int(3)], "let go of");
        // Bound, then gone before the sync is done.
        assert_eq!(peer.method(0, 6)[4], Value::Int(4), "3 not given back yet");
        peer.send(&event(0, 5, vec![Value::Int(4), Value::Int(51)]));
        peer.send(&event(0, 4, vec![Value::Int(4)]));
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let unbound = connection.create_object(&text("link-factory"), Interface::Link, &told(), ANSWER);
    assert!(
        matches!(&unbound, Err(Error::Unbound { factory }) if *factory == text("link-factory")),
        "{unbound:?}"
    );
    let gone = connection.create_object(&text("link-factory"), Interface::Link, &told(), ANSWER);
    assert!(
        matches!(&gone, Err(Error::Withdrawn { factory }) if *factory == text("link-factory")),
        "{gone:?}"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-10, REQ-PIPEWIRE-11. Technique: partition. Oracle: specification.
#[test]
fn a_refused_enumeration_setting_or_destruction_is_the_call_s_error() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        made(
            peer,
            "spa-device-factory",
            "PipeWire:Interface:Device",
            3,
            50,
        );
        for (id, opcode) in [(3, 2), (3, 3), (2, 2)] {
            let call = peer.message();
            assert_eq!((call.id, call.opcode), (id, opcode));
            let sync = peer.method(0, 2);
            peer.send(&refusal_of(id, call.sequence, -22, "refused"));
            peer.send(&event(0, 1, sync));
        }
        // The device's object gone: its id given back.
        peer.send(&event(0, 4, vec![Value::Int(3)]));
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let device = connection
        .create_object(
            &text("spa-device-factory"),
            Interface::Device,
            &told(),
            ANSWER,
        )
        .expect("made");
    let refused = |result: Result<(), Error>| {
        assert!(
            matches!(&result, Err(Error::Refused { refusal }) if refusal.result == -22),
            "{result:?}"
        );
    };
    refused(connection.enum_params(&device, 8, ANSWER).map(drop));
    refused(connection.set_param(&device, 9, &Value::Int(0), ANSWER));
    refused(connection.destroy_global(77, ANSWER));
    connection.roundtrip(ANSWER).expect("synchronised");
    let gone = connection.set_param(&device, 9, &Value::Int(0), ANSWER);
    assert!(matches!(gone, Err(Error::Gone { global: 50 })), "{gone:?}");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8, REQ-PIPEWIRE-10. Technique: fault-injection. Oracle: specification.
#[test]
fn an_object_made_on_a_closing_or_broken_connection_fails_as_the_connection_does() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        // Read, never answered: the daemon closes.
        assert_eq!(peer.method(0, 6)[4], Value::Int(3));
    });
    let mut connection = fake.opened();
    let closed = connection.create_object(&text("adapter"), Interface::Node, &told(), ANSWER);
    assert!(matches!(closed, Err(Error::Closed)), "{closed:?}");
    fake.ended();
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        // An event of the registry not of its shape.
        peer.send(&event(2, 0, vec![Value::Int(1)]));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    drained_until_broken(&mut connection);
    let refused = connection.create_object(&text("adapter"), Interface::Node, &told(), ANSWER);
    assert!(matches!(refused, Err(Error::Broken)), "{refused:?}");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8, REQ-PIPEWIRE-10. Technique: fault-injection. Oracle: specification.
#[test]
fn a_made_object_not_answered_in_time_is_let_go_of() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        // Read, its sync never answered: the client's wait ends at its
        // bound, and the object, made all the same, is let go of.
        assert_eq!(peer.method(0, 6)[4], Value::Int(3));
        peer.method(0, 2);
        assert_eq!(peer.method(0, 7), vec![Value::Int(3)], "let go of");
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let within = Duration::from_millis(200);
    let late = connection.create_object(&text("adapter"), Interface::Node, &told(), within);
    assert!(
        matches!(late, Err(Error::TimedOut(waited)) if waited == within),
        "{late:?}"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8, REQ-PIPEWIRE-10. Technique: fault-injection. Oracle: specification.
#[test]
fn a_made_object_whose_destruction_cannot_be_written_fails_still_as_not_answered() {
    let (done, until_done) = std::sync::mpsc::channel::<()>();
    let fake = Fake::serve(move |peer| {
        peer.welcome(&graph());
        assert_eq!(peer.method(0, 6)[4], Value::Int(3));
        peer.method(0, 2);
        // Never answered, and nothing more read: the client's
        // destruction of the object cannot be written (EPIPE).
        peer.stream()
            .shutdown(std::net::Shutdown::Read)
            .expect("shut for reading");
        until_done.recv().expect("the client's call ended");
    });
    let mut connection = fake.opened();
    let within = Duration::from_millis(200);
    let late = connection.create_object(&text("adapter"), Interface::Node, &told(), within);
    assert!(
        matches!(late, Err(Error::TimedOut(waited)) if waited == within),
        "{late:?}"
    );
    done.send(()).expect("the fake waits");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-10. Technique: partition. Oracle: specification.
#[test]
fn an_object_of_an_interface_no_factory_makes_is_refused_before_anything_is_sent() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        assert!(peer.closed(), "nothing was sent");
    });
    let mut connection = fake.opened();
    for interface in [Interface::Core, Interface::Registry, Interface::Client] {
        let refused = connection.create_object(&text("adapter"), interface, &told(), ANSWER);
        assert!(
            matches!(&refused, Err(Error::Unmade { interface: word }) if *word == interface.word()),
            "{refused:?}"
        );
    }
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8, REQ-PIPEWIRE-11. Technique: boundary. Oracle: specification.
#[test]
fn an_enumeration_answered_without_end_ends_at_its_bound() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        made(
            peer,
            "spa-device-factory",
            "PipeWire:Interface:Device",
            3,
            50,
        );
        let enumerated = peer.method(3, 2);
        let Value::Int(asked) = enumerated[0] else {
            panic!("{enumerated:?}")
        };
        peer.method(0, 2);
        // Values of the call's own sequence, each taken, without end:
        // until the client goes.
        let bytes = param(3, asked, 0, Value::Int(10)).encode().expect("short");
        while std::io::Write::write_all(&mut peer.stream(), &bytes).is_ok() {}
    });
    let mut connection = fake.opened();
    let device = connection
        .create_object(
            &text("spa-device-factory"),
            Interface::Device,
            &told(),
            ANSWER,
        )
        .expect("made");
    let within = Duration::from_millis(200);
    let flooded = connection.enum_params(&device, ParamId::EnumProfile.number(), within);
    assert!(
        matches!(flooded, Err(Error::TimedOut(waited)) if waited == within),
        "{flooded:?}"
    );
    drop(connection);
    fake.ended();
}
