// SPDX-License-Identifier: Apache-2.0

//! The connection against a daemon of the test's own (`common::fake`),
//! which answers by script: the handshake, every call's messages and their
//! answers as `protocol.dox` documents them, and each way a daemon can
//! fail the client -- silence, a close, a frame that breaks the layout,
//! an event not of its shape, descriptors that do not come -- which
//! PipeWire's own daemon is never made to do.

mod common;

use std::fs::File;
use std::os::fd::AsFd;
use std::time::Duration;

use atomos_pipewire::client_node::ClientNodeMethod;
use atomos_pipewire::connection::{Connection, Error, MOST_DESCRIPTORS, MOST_PAST, MOST_QUEUED};
use atomos_pipewire::message::Footer;
use atomos_pipewire::permissions::{Permission, Permissions, Target};
use atomos_pipewire::pod::Value;
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::{CoreMethod, Event, Interface, Refusal};
use atomos_pipewire::sound::session::{MOST_EVENTS, Session};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::SendFlags;
use atomos_syscall_process::Errno;

use common::fake::{
    ANSWER, Fake, OWN_CLIENT, Peer, SOCKET, VERSION, event, global, graph, refusal_of, word,
};

/// Verifies: REQ-PIPEWIRE-5. Technique: scenario. Oracle: specification.
#[test]
fn an_opened_connection_holds_the_registry_whole_and_knows_its_own_client() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    assert_eq!(connection.client(), Some(OWN_CLIENT));
    assert_eq!(
        connection
            .core()
            .and_then(|core| core.version.as_ref())
            .map(ToString::to_string),
        Some(VERSION.to_owned())
    );
    let ids: Vec<u32> = connection
        .registry()
        .iter()
        .map(|global| global.id)
        .collect();
    assert_eq!(ids, [0, 31, OWN_CLIENT, 36]);
    assert!(connection.pending());
    let mut handed = Vec::new();
    while let Some(event) = connection.receive(Duration::ZERO).expect("received") {
        handed.push(event);
    }
    assert!(matches!(handed.first(), Some(Event::CoreInfo(_))));
    let globals: Vec<u32> = handed
        .iter()
        .filter_map(|event| match event {
            Event::Global(global) => Some(global.id),
            _ => None,
        })
        .collect();
    assert_eq!(globals, [0, OWN_CLIENT, 36, 31], "in the order they came");
    assert!(!connection.pending());
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8. Technique: state-transition. Oracle: specification.
#[test]
fn a_ping_is_answered_with_a_pong_of_its_object_and_sequence() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        let sync = peer.method(0, 2);
        peer.send(&event(0, 2, vec![Value::Int(0), Value::Int(-7)]));
        assert_eq!(peer.method(0, 3), vec![Value::Int(0), Value::Int(-7)]);
        peer.send(&event(0, 1, sync));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    connection.roundtrip(ANSWER).expect("synchronised");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8. Technique: partition. Oracle: specification.
#[test]
fn a_done_of_another_object_with_the_sync_s_sequence_does_not_end_the_sync() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        let sync = peer.method(0, 2);
        let [_, sequence] = sync.as_slice() else {
            panic!("a sync is of an object and a sequence");
        };
        peer.send(&event(0, 1, vec![Value::Int(-1), sequence.clone()]));
        peer.send(&global(40, "PipeWire:Interface:Node", &[]));
        peer.send(&event(0, 1, sync));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    connection.roundtrip(ANSWER).expect("synchronised");
    assert!(
        connection.registry().get(40).is_some(),
        "the sync ended at its own Done"
    );
    drop(connection);
    fake.ended();
}

/// The permissions a manager sets: none on the camera's node, read and
/// execute on everything else.
fn grants() -> Vec<Permission> {
    vec![
        Permission {
            target: Target::Default,
            permissions: Permissions::READ | Permissions::EXECUTE,
        },
        Permission {
            target: Target::Global(31),
            permissions: Permissions::empty(),
        },
    ]
}

/// Verifies: REQ-PIPEWIRE-6. Technique: scenario. Oracle: specification.
#[test]
fn a_client_is_bound_and_given_its_permissions_in_one_message_and_a_sync() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        assert_eq!(
            peer.method(2, 1),
            vec![
                Value::Int(36),
                common::fake::string("PipeWire:Interface:Client"),
                Value::Int(3),
                Value::Int(3),
            ],
            "Bind of the client 36 to proxy 3, version 3"
        );
        peer.synchronise(Footer::default());
        assert_eq!(
            peer.method(3, 4),
            vec![
                Value::Int(2),
                Value::Int(-1),
                Value::Int(0o500),
                Value::Int(31),
                Value::Int(0),
            ]
        );
        peer.synchronise(Footer::default());
    });
    let mut connection = fake.opened();
    let client = connection.bind_client(36, ANSWER).expect("bound");
    assert_eq!(client.global(), 36);
    connection
        .update_permissions(&client, &grants(), ANSWER)
        .expect("set");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-6. Technique: decision-table. Oracle: specification.
#[test]
fn a_refusal_of_the_permissions_set_is_the_call_s_error_and_another_s_is_handed_on() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        let update = peer.message();
        let refusal = |sequence: u32, text: &str| {
            event(
                0,
                3,
                vec![
                    Value::Int(3),
                    Value::Int(word(sequence)),
                    Value::Int(-13),
                    common::fake::string(text),
                ],
            )
        };
        peer.send(&refusal(update.sequence + 100, "an earlier refusal"));
        peer.send(&refusal(update.sequence, "no permission to call method 4"));
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let client = connection.bind_client(36, ANSWER).expect("bound");
    let refused = connection.update_permissions(&client, &grants(), ANSWER);
    match refused {
        Err(Error::Refused { refusal }) => {
            assert_eq!(refusal.result, -13);
            assert_eq!(
                refusal.message.map(|message| message.to_string()),
                Some("no permission to call method 4".to_owned())
            );
        }
        other => panic!("not refused: {other:?}"),
    }
    let mut errors = Vec::new();
    while let Some(event) = connection.receive(Duration::ZERO).expect("received") {
        if let Event::Error(Refusal { message, .. }) = event {
            errors.push(message.map(|message| message.to_string()));
        }
    }
    assert_eq!(errors, [Some("an earlier refusal".to_owned())]);
    drop(connection);
    fake.ended();
}

/// `Client::Permissions` from `index`, of `entries`.
fn permissions_event(index: u32, entries: &[(u32, u32)]) -> atomos_pipewire::message::Message {
    let mut list = vec![Value::Int(i32::try_from(entries.len()).expect("few"))];
    for (id, bits) in entries {
        list.push(Value::Int(word(*id)));
        list.push(Value::Int(word(*bits)));
    }
    event(3, 1, vec![Value::Int(word(index)), Value::Struct(list)])
}

/// Verifies: REQ-PIPEWIRE-6. Technique: boundary. Oracle: specification.
#[test]
fn permissions_are_read_from_each_index_until_a_reply_comes_short() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(3, 3), vec![Value::Int(0), Value::Int(1024)]);
        let mut first = vec![(u32::MAX, 0o400)];
        first.extend((0..1023).map(|id| (id, u32::MAX)));
        peer.send(&permissions_event(0, &first));
        assert_eq!(peer.method(3, 3), vec![Value::Int(1024), Value::Int(1024)]);
        // A page of an earlier reading, late: not this reading's.
        peer.send(&permissions_event(0, &[(31, 0o700)]));
        peer.send(&global(37, "PipeWire:Interface:Node", &[]));
        peer.send(&permissions_event(1024, &[(31, 0), (36, 0o710)]));
    });
    let mut connection = fake.opened();
    let client = connection.bind_client(36, ANSWER).expect("bound");
    let held = connection.permissions(&client, ANSWER).expect("read");
    assert_eq!(held.default, Some(Permissions::READ));
    assert_eq!(held.on(31), Permissions::empty());
    assert_eq!(held.on(36), Permissions::ALL);
    assert_eq!(
        held.on(5),
        Permissions::READ,
        "an entry held invalid is the default's"
    );
    assert!(
        connection.registry().get(37).is_some(),
        "what came between is taken in"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-6, REQ-PIPEWIRE-8. Technique: partition. Oracle: specification.
#[test]
fn a_refused_reading_of_permissions_is_the_call_s_error() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        let asked = peer.message();
        peer.send(&event(
            0,
            3,
            vec![
                Value::Int(3),
                Value::Int(word(asked.sequence)),
                Value::Int(-13),
                Value::None,
            ],
        ));
    });
    let mut connection = fake.opened();
    let client = connection.bind_client(36, ANSWER).expect("bound");
    let refused = connection.permissions(&client, ANSWER);
    assert!(
        matches!(&refused, Err(Error::Refused { refusal }) if refusal.result == -13 && refusal.message.is_none()),
        "{refused:?}"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-7. Technique: state-transition. Oracle: specification.
#[test]
fn the_registry_s_generation_read_is_told_once_in_the_next_message_s_footer() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        let mut added = global(40, "PipeWire:Interface:Node", &[]);
        added.footer = Footer {
            generation: Some(9),
        };
        peer.send(&added);
        let mut stale = global(41, "PipeWire:Interface:Node", &[]);
        stale.footer = Footer {
            generation: Some(4),
        };
        peer.send(&stale);
        for told in [Some(9), None] {
            let sync = peer.message();
            assert_eq!((sync.id, sync.opcode), (0, 2));
            assert_eq!(sync.footer.generation, told, "the highest read, once");
            let Value::Struct(fields) = sync.payload else {
                panic!("a sync's payload is a struct");
            };
            peer.send(&event(0, 1, fields));
        }
    });
    let mut connection = fake.opened();
    loop {
        let event = connection.receive(ANSWER).expect("received");
        if matches!(event, Some(Event::Global(global)) if global.id == 41) {
            break;
        }
    }
    connection.roundtrip(ANSWER).expect("synchronised");
    connection.roundtrip(ANSWER).expect("synchronised");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-5. Technique: decision-table. Oracle: specification.
#[test]
fn only_a_seen_global_of_the_interface_asked_for_is_bound() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        assert_eq!(
            peer.method(2, 1)[1],
            common::fake::string("PipeWire:Interface:Node")
        );
        peer.synchronise(Footer::default());
        peer.send(&event(
            3,
            0,
            vec![
                Value::Int(31),
                Value::Int(0),
                Value::Int(1),
                Value::Long(0b100),
                Value::Int(0),
                Value::Int(1),
                Value::Id(3),
                Value::None,
                common::fake::dictionary(&[]),
                Value::Struct(vec![Value::Int(0)]),
            ],
        ));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    assert!(matches!(
        connection.bind_client(99, ANSWER),
        Err(Error::Unseen(99))
    ));
    assert!(matches!(
        connection.bind_client(31, ANSWER),
        Err(Error::Interface {
            global: 31,
            interface: "PipeWire:Interface:Client"
        })
    ));
    assert!(matches!(
        connection.bind_object(36, ANSWER),
        Err(Error::Interface { global: 36, .. })
    ));
    assert!(matches!(
        connection.bind_object(0, ANSWER),
        Err(Error::Interface { global: 0, .. })
    ));
    assert!(matches!(
        connection.bind_object(99, ANSWER),
        Err(Error::Unseen(99))
    ));
    while connection
        .receive(Duration::ZERO)
        .expect("received")
        .is_some()
    {}
    let node = connection.bind_object(31, ANSWER).expect("bound");
    assert_eq!(node.global(), 31);
    let info = connection.receive(ANSWER).expect("received");
    assert!(
        matches!(&info, Some(Event::NodeInfo(info)) if info.id == 31),
        "{info:?}"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-5. Technique: state-transition. Oracle: specification.
#[test]
fn a_released_proxy_s_events_are_passed_over_and_its_id_is_given_out_once_given_back() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        assert_eq!(peer.method(2, 1)[3], Value::Int(3));
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(0, 7), vec![Value::Int(3)], "Destroy of proxy 3");
        assert_eq!(peer.method(2, 1)[3], Value::Int(4), "3 not given back yet");
        peer.synchronise(Footer::default());
        peer.send(&event(
            3,
            0,
            vec![
                Value::Int(36),
                Value::Long(0),
                common::fake::dictionary(&[]),
            ],
        ));
        peer.send(&event(0, 4, vec![Value::Int(3)]));
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(0, 7), vec![Value::Int(4)], "Destroy of proxy 4");
        assert_eq!(peer.method(2, 1)[3], Value::Int(3), "3 given back");
        peer.synchronise(Footer::default());
    });
    let mut connection = fake.opened();
    while connection
        .receive(Duration::ZERO)
        .expect("received")
        .is_some()
    {}
    let first = connection.bind_client(36, ANSWER).expect("bound");
    connection.release(first, ANSWER).expect("released");
    let second = connection.bind_client(36, ANSWER).expect("bound");
    connection.roundtrip(ANSWER).expect("synchronised");
    assert!(
        !connection.pending(),
        "the released proxy's information is passed over"
    );
    connection.release(second, ANSWER).expect("released");
    let node = connection.bind_object(31, ANSWER).expect("bound");
    assert_eq!(node.global(), 31);
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8. Technique: partition. Oracle: specification.
#[test]
fn memory_and_its_descriptor_and_a_bound_id_are_answered_by_the_connection_alone() {
    let fake = Fake::serve(|peer: &mut Peer| {
        peer.welcome(&[]);
        let null = File::open("/dev/null").expect("a file every Linux has");
        let mut memory = event(
            0,
            6,
            vec![Value::Int(1), Value::Id(1), Value::Fd(0), Value::Int(0)],
        );
        memory.descriptors = 1;
        peer.send_with(&memory, &[null.as_fd()]);
        peer.send(&event(0, 7, vec![Value::Int(1)]));
        peer.send(&event(0, 5, vec![Value::Int(3), Value::Int(31)]));
        peer.synchronise(Footer::default());
    });
    let mut connection = fake.opened();
    while connection
        .receive(Duration::ZERO)
        .expect("received")
        .is_some()
    {}
    connection.roundtrip(ANSWER).expect("synchronised");
    assert!(!connection.pending());
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8. Technique: fault-injection. Oracle: specification.
#[test]
fn a_daemon_that_closes_ends_the_call_as_closed() {
    // Closed before the call is written: the write finds it.
    let fake = Fake::serve(|peer| peer.welcome(&[]));
    let mut connection = fake.opened();
    fake.ended();
    let closed = connection.roundtrip(ANSWER);
    assert!(matches!(closed, Err(Error::Closed)), "{closed:?}");
    // Closed once the call is read: the read finds its end.
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        peer.method(0, 2);
    });
    let mut connection = fake.opened();
    let closed = connection.roundtrip(ANSWER);
    assert!(matches!(closed, Err(Error::Closed)), "{closed:?}");
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-6, REQ-PIPEWIRE-8. Technique: boundary. Oracle: specification.
#[test]
fn a_reading_of_permissions_that_does_not_come_ends_at_its_bound() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        peer.method(3, 3);
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let client = connection.bind_client(36, ANSWER).expect("bound");
    let within = Duration::from_millis(200);
    let silent = connection.permissions(&client, within);
    assert!(
        matches!(silent, Err(Error::TimedOut(waited)) if waited == within),
        "{silent:?}"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8. Technique: fault-injection. Oracle: specification.
#[test]
fn a_call_not_written_whole_in_time_ends_at_its_bound_and_the_stream_with_it() {
    let (told, waits) = std::sync::mpsc::channel::<()>();
    let fake = Fake::serve(move |peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        // Nothing more read until the client's call has ended.
        waits.recv().expect("told");
    });
    let mut connection = fake.opened();
    let client = connection.bind_client(36, ANSWER).expect("bound");
    let within = Duration::from_millis(200);
    let blocked = connection.update_permissions(&client, &many(), within);
    assert!(
        matches!(blocked, Err(Error::TimedOut(waited)) if waited == within),
        "{blocked:?}"
    );
    assert!(
        matches!(connection.roundtrip(ANSWER), Err(Error::Broken)),
        "half a message written"
    );
    told.send(()).expect("the fake waits");
    drop(connection);
    fake.ended();
}

/// Megabytes of permissions, more than a socket's buffer holds.
fn many() -> Vec<Permission> {
    (0..100_000)
        .map(|id| Permission {
            target: Target::Global(id),
            permissions: Permissions::READ,
        })
        .collect()
}

/// Verifies: REQ-PIPEWIRE-6, REQ-PIPEWIRE-8. Technique: boundary. Oracle: specification.
#[test]
fn a_call_longer_than_the_socket_s_buffer_is_written_whole_as_the_daemon_reads_it() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        let update = peer.method(3, 4);
        assert_eq!(update.len(), 1 + 2 * 100_000, "every entry came");
        assert_eq!(update[0], Value::Int(100_000));
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let client = connection.bind_client(36, ANSWER).expect("bound");
    connection
        .update_permissions(&client, &many(), ANSWER)
        .expect("set");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8. Technique: boundary. Oracle: specification,
/// and unix(7): a connect to a socket whose queue stays full waits in
/// `connect(2)` for room until its bound, and is timed out there.
#[test]
fn a_socket_whose_queue_stays_full_is_waited_on_until_the_bound() {
    let directory = atomos_testkit::shallow::directory("pipewire-queue")
        .expect("a directory of the test's own");
    let (_listener, _queued) = atomos_testkit::listening::full(&directory.path().join(SOCKET));
    let opened = File::open(directory.path()).expect("open");
    let within = Duration::from_millis(200);
    let started = std::time::Instant::now();
    let full = Connection::open(opened.as_fd(), SOCKET, &Properties::new(), within);
    assert!(
        matches!(full, Err(Error::Connect(Errno::TIMEDOUT))),
        "{full:?}"
    );
    assert!(started.elapsed() >= within, "waited until the bound");
}

/// Verifies: REQ-PIPEWIRE-8. Technique: boundary. Oracle: specification.
#[test]
fn a_daemon_that_does_not_answer_ends_the_wait_at_its_bound() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        peer.method(0, 2);
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let within = Duration::from_millis(200);
    let silent = connection.roundtrip(within);
    assert!(
        matches!(silent, Err(Error::TimedOut(waited)) if waited == within),
        "{silent:?}"
    );
    // What came before is handed on, and then nothing within the bound.
    while connection.receive(within).expect("received").is_some() {}
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-4, REQ-PIPEWIRE-8. Technique: fault-injection. Oracle: specification.
#[test]
fn a_frame_that_breaks_the_layout_ends_the_connection_for_good() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        peer.method(0, 2);
        let mut bytes = [0_u32, 8, 0, 0]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect::<Vec<u8>>();
        bytes.extend([0; 8]);
        peer.send_bytes(&bytes);
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let broken = connection.roundtrip(ANSWER);
    assert!(matches!(broken, Err(Error::Message(_))), "{broken:?}");
    assert!(matches!(connection.roundtrip(ANSWER), Err(Error::Broken)));
    assert!(matches!(
        connection.bind_client(36, ANSWER),
        Err(Error::Unseen(36))
    ));
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-5, REQ-PIPEWIRE-8. Technique: fault-injection. Oracle: specification.
#[test]
fn an_event_not_of_its_shape_ends_the_connection_for_good() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        peer.method(0, 2);
        peer.send(&event(2, 0, vec![Value::Int(1)]));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let broken = connection.roundtrip(ANSWER);
    assert!(matches!(broken, Err(Error::Event(_))), "{broken:?}");
    assert!(matches!(connection.roundtrip(ANSWER), Err(Error::Broken)));
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-4, REQ-PIPEWIRE-8. Technique: fault-injection. Oracle: specification.
#[test]
fn descriptors_a_message_says_and_that_do_not_come_end_the_connection() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        let mut memory = event(
            0,
            6,
            vec![Value::Int(1), Value::Id(1), Value::Fd(0), Value::Int(0)],
        );
        memory.descriptors = 1;
        peer.method(0, 2);
        peer.send(&memory);
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let broken = connection.roundtrip(ANSWER);
    assert!(matches!(broken, Err(Error::Descriptors)), "{broken:?}");
    assert!(matches!(connection.roundtrip(ANSWER), Err(Error::Broken)));
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-3, REQ-PIPEWIRE-8. Technique: boundary. Oracle: specification.
#[test]
fn more_descriptors_than_the_daemon_s_bound_waiting_end_the_connection() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        let null = File::open("/dev/null").expect("a file every Linux has");
        // One more than the bound, beside one byte of a header that never
        // comes whole.
        let many = vec![null.as_fd(); MOST_DESCRIPTORS + 1];
        peer.method(0, 2);
        atomos_syscall::net::sendmsg(
            &peer.stream,
            &[0],
            &many,
            atomos_syscall::net::SendFlags::NOSIGNAL,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let broken = connection.roundtrip(ANSWER);
    assert!(matches!(broken, Err(Error::Descriptors)), "{broken:?}");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8. Technique: partition. Oracle: observation.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn the_connection_s_descriptor_is_readable_once_the_daemon_sent_something() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        peer.method(0, 7);
        peer.send(&global(40, "PipeWire:Interface:Node", &[]));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    // A release waits for no answer: the global comes after it, while
    // nothing of the connection's reads the socket.
    let client = connection.bind_client(36, ANSWER).expect("bound");
    connection.release(client, ANSWER).expect("released");
    let mut ready = [PollFd::new(&connection, PollFlags::IN)];
    let timeout = atomos_syscall::time::Timespec::from(ANSWER);
    assert_eq!(
        atomos_syscall::event::poll(&mut ready, Some(&timeout)),
        Ok(1)
    );
    loop {
        match connection.receive(ANSWER).expect("received") {
            Some(Event::Global(global)) if global.id == 40 => break,
            Some(_) => {}
            None => panic!("the global did not come"),
        }
    }
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8. Technique: partition. Oracle: specification.
#[test]
fn a_name_that_is_no_one_name_in_the_directory_is_refused_before_a_connection() {
    let directory = tempfile::tempdir().expect("a directory");
    let opened = File::open(directory.path()).expect("open");
    let long = "s".repeat(120);
    for name in ["", ".", "..", "a/b", long.as_str()] {
        let refused = Connection::open(opened.as_fd(), name, &Properties::new(), ANSWER);
        assert!(
            matches!(&refused, Err(Error::Name(refused)) if refused == name),
            "{name}: {refused:?}"
        );
    }
    let absent = Connection::open(opened.as_fd(), SOCKET, &Properties::new(), ANSWER);
    assert!(
        matches!(absent, Err(Error::Connect(Errno::NOENT))),
        "{absent:?}"
    );
}

/// Verifies: REQ-PIPEWIRE-14. Technique: fault-injection -- a daemon that
/// refuses the node, a node the daemon took away, and one asked of a
/// daemon closed already. Oracle: specification.
#[test]
fn a_client_node_refused_taken_away_or_asked_too_late_is_the_call_s_error() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        // Refused, as a daemon without the factory answers (`impl-core.c`),
        // and its id given back.
        let create = peer.message();
        assert_eq!((create.id, create.opcode), (0, 6));
        let sync = peer.method(0, 2);
        peer.send(&refusal_of(
            3,
            create.sequence,
            -2,
            "unknown factory client-node",
        ));
        peer.send(&event(0, 4, vec![Value::Int(3)]));
        peer.send(&event(0, 1, sync));
        // Made, then taken away.
        assert_eq!(peer.method(0, 6)[4], Value::Int(3), "3 given back");
        peer.synchronise(Footer::default());
        let sync = peer.method(0, 2);
        peer.send(&event(0, 4, vec![Value::Int(3)]));
        peer.send(&event(0, 1, sync));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let refused = connection.create_client_node(&Properties::new(), ANSWER);
    assert!(
        matches!(&refused, Err(Error::Refused { refusal }) if refusal.result == -2 && refusal.id == 3),
        "{refused:?}"
    );
    let node = connection
        .create_client_node(&Properties::new(), ANSWER)
        .expect("made");
    connection.roundtrip(ANSWER).expect("synchronised");
    let gone = connection.send_client_node(&node, &ClientNodeMethod::SetActive(true), ANSWER);
    assert!(matches!(gone, Err(Error::Gone { global: 3 })), "{gone:?}");
    drop(connection);
    fake.ended();
    // Asked of a daemon closed already: the write finds it.
    let fake = Fake::serve(|peer| peer.welcome(&[]));
    let mut connection = fake.opened();
    fake.ended();
    let closed = connection.create_client_node(&Properties::new(), ANSWER);
    assert!(matches!(closed, Err(Error::Closed)), "{closed:?}");
}

/// Verifies: REQ-PIPEWIRE-8, REQ-PIPEWIRE-14. Technique: boundary -- a
/// memory naming the descriptor one past those its message carried.
/// Oracle: specification.
#[test]
fn memory_whose_descriptor_is_not_among_those_its_message_carried_ends_the_connection() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&[]);
        let null = File::open("/dev/null").expect("a file every Linux has");
        let mut memory = event(
            0,
            6,
            vec![Value::Int(1), Value::Id(1), Value::Fd(1), Value::Int(0)],
        );
        memory.descriptors = 1;
        peer.method(0, 2);
        peer.send_with(&memory, &[null.as_fd()]);
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let broken = connection.roundtrip(ANSWER);
    assert!(matches!(broken, Err(Error::Descriptors)), "{broken:?}");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-5, REQ-PIPEWIRE-6. Technique: state-transition. Oracle: specification.
#[test]
fn a_bind_the_daemon_refuses_is_the_call_s_error_and_its_id_given_out_once_given_back() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        let bind = peer.message();
        assert_eq!((bind.id, bind.opcode), (2, 1));
        let sync = peer.method(0, 2);
        // As the daemon answers a bind of a global gone meanwhile
        // (`impl-core.c`): the error of the new id, and the id given back.
        peer.send(&refusal_of(3, bind.sequence, -2, "no global 36"));
        peer.send(&event(0, 4, vec![Value::Int(3)]));
        peer.send(&event(0, 1, sync));
        assert_eq!(peer.method(2, 1)[3], Value::Int(3), "3 given back");
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let refused = connection.bind_client(36, ANSWER);
    assert!(
        matches!(&refused, Err(Error::Refused { refusal }) if refusal.result == -2 && refusal.id == 3),
        "{refused:?}"
    );
    connection.bind_client(36, ANSWER).expect("bound");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-6, REQ-PIPEWIRE-7. Technique: state-transition. Oracle: specification.
#[test]
fn a_proxy_whose_object_went_is_gone_and_no_call_reaches_the_proxy_its_id_went_to() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        assert_eq!(peer.method(2, 1)[3], Value::Int(3));
        peer.synchronise(Footer::default());
        // The client of 36 went: the daemon destroys its resource of it
        // and gives the id back.
        let sync = peer.method(0, 2);
        peer.send(&event(0, 4, vec![Value::Int(3)]));
        peer.send(&event(0, 1, sync));
        assert_eq!(peer.method(2, 1)[3], Value::Int(3), "3 given out again");
        peer.synchronise(Footer::default());
        // Only the second proxy's call comes; the first's are refused
        // before anything is sent.
        assert_eq!(peer.method(3, 4)[0], Value::Int(2));
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let first = connection.bind_client(36, ANSWER).expect("bound");
    connection.roundtrip(ANSWER).expect("synchronised");
    let second = connection.bind_client(36, ANSWER).expect("bound");
    assert!(matches!(
        connection.update_permissions(&first, &grants(), ANSWER),
        Err(Error::Gone { global: 36 })
    ));
    assert!(matches!(
        connection.permissions(&first, ANSWER),
        Err(Error::Gone { global: 36 })
    ));
    connection
        .release(first, ANSWER)
        .expect("let go of as it is");
    connection
        .update_permissions(&second, &grants(), ANSWER)
        .expect("set");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-6. Technique: partition. Oracle: specification.
#[test]
fn a_call_on_a_proxy_the_daemon_no_longer_knows_is_refused_by_the_core() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        let update = peer.message();
        let sync = peer.method(0, 2);
        // As the daemon answers a message for a resource it destroyed
        // (`module-protocol-native.c`): an error of the core's, with the
        // message's sequence.
        peer.send(&refusal_of(
            0,
            update.sequence,
            -2,
            "unknown resource 3 op:4",
        ));
        peer.send(&event(0, 1, sync));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let client = connection.bind_client(36, ANSWER).expect("bound");
    let refused = connection.update_permissions(&client, &grants(), ANSWER);
    assert!(
        matches!(&refused, Err(Error::Refused { refusal }) if refusal.id == 0 && refusal.result == -2),
        "{refused:?}"
    );
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8, REQ-PIPEWIRE-9. Technique: fault-injection. Oracle: specification.
#[test]
fn an_object_s_event_that_does_not_read_is_handed_on_as_unreadable_and_the_connection_goes_on() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        // A node's information whose payload is no POD, and one not of its
        // shape: what another client chose, handed on by the daemon -- and
        // before them one of an object the client never bound, passed over.
        for object in [99_u32, 3] {
            let mut bytes = [object, 8, 0, 0]
                .iter()
                .flat_map(|word| word.to_ne_bytes())
                .collect::<Vec<u8>>();
            bytes.extend([0; 8]);
            peer.send_bytes(&bytes);
        }
        peer.send(&event(3, 0, vec![Value::Int(1)]));
        peer.synchronise(Footer::default());
        assert_eq!(
            peer.method(0, 7),
            vec![Value::Int(3)],
            "Destroy of the node's proxy"
        );
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    while connection
        .receive(Duration::ZERO)
        .expect("received")
        .is_some()
    {}
    let node = connection.bind_object(31, ANSWER).expect("bound");
    assert_eq!(node.global(), 31);
    for _ in 0..2 {
        let event = connection.receive(ANSWER).expect("received");
        assert!(
            matches!(
                event,
                Some(Event::Unreadable {
                    object: 31,
                    interface: Interface::Node,
                    opcode: 0
                })
            ),
            "{event:?}"
        );
    }
    connection.roundtrip(ANSWER).expect("synchronised");
    connection.release(node, ANSWER).expect("released");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-8. Technique: boundary. Oracle: specification.
#[test]
fn a_daemon_that_never_stops_sending_ends_the_wait_at_its_bound() {
    // Events the client passes over -- of an object it never bound -- and
    // events it keeps for the caller -- a global gone --, each without end:
    // until the client goes.
    for object in [99, 2] {
        let fake = Fake::serve(move |peer| {
            peer.welcome(&[]);
            let bytes = event(object, 1, vec![Value::Int(40)])
                .encode()
                .expect("short");
            while std::io::Write::write_all(&mut peer.stream, &bytes).is_ok() {}
        });
        let mut connection = fake.opened();
        let within = Duration::from_millis(200);
        let flooded = connection.roundtrip(within);
        assert!(
            matches!(flooded, Err(Error::TimedOut(waited)) if waited == within),
            "{object}: {flooded:?}"
        );
        drop(connection);
        fake.ended();
    }
}

/// Verifies: REQ-PIPEWIRE-5. Technique: state-transition. Oracle: specification.
#[test]
fn a_proxy_that_goes_before_its_bind_is_done_is_gone() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        let sync = peer.method(0, 2);
        // The client of 36 went right after the bind: its resource
        // destroyed and the id given back before the sync's end.
        peer.send(&event(0, 4, vec![Value::Int(3)]));
        peer.send(&event(0, 1, sync));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    let gone = connection.bind_client(36, ANSWER);
    assert!(matches!(gone, Err(Error::Gone { global: 36 })), "{gone:?}");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-7. Technique: state-transition. Oracle: specification.
#[test]
fn the_generation_beside_an_event_that_does_not_read_is_read_all_the_same() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        peer.method(2, 1);
        peer.synchronise(Footer::default());
        // A node's information whose payload is no POD -- eight bytes of an
        // unknown type -- the registry's generation in its footer, which
        // the daemon tells only once.
        let footer = Value::Struct(vec![Value::Id(0), Value::Struct(vec![Value::Long(9)])])
            .encode()
            .expect("short");
        let size = u32::try_from(16 + footer.len()).expect("short");
        let mut bytes = [3_u32, size, 0, 0, 8, 0, 0, 0]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect::<Vec<u8>>();
        bytes.extend(footer);
        peer.send_bytes(&bytes);
        let sync = peer.message();
        assert_eq!((sync.id, sync.opcode), (0, 2));
        assert_eq!(sync.footer.generation, Some(9), "the generation read");
        let Value::Struct(fields) = sync.payload else {
            panic!("a sync's payload is a struct");
        };
        peer.send(&event(0, 1, fields));
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    connection.bind_object(31, ANSWER).expect("bound");
    loop {
        match connection.receive(ANSWER).expect("received") {
            Some(Event::Unreadable { object: 31, .. }) => break,
            Some(_) => {}
            None => panic!("the node's information did not come"),
        }
    }
    connection.roundtrip(ANSWER).expect("synchronised");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-5, REQ-PIPEWIRE-8. Technique: state-transition. Oracle: specification.
#[test]
fn a_bind_not_written_in_time_leaves_its_id_free_for_the_next() {
    let (told, waits) = std::sync::mpsc::channel::<usize>();
    let fake = Fake::serve(move |peer| {
        peer.welcome(&graph());
        // Nothing read until the client's first bind has ended; then what
        // filled the socket, and the one bind that came.
        let filled = waits.recv().expect("told");
        for _ in 0..filled {
            peer.method(0, 3);
        }
        assert_eq!(peer.method(2, 1)[3], Value::Int(3), "id 3, never given out");
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    // The socket filled to the last message with pongs, each written whole,
    // so that the bind finds no room at all.
    let pong = CoreMethod::Pong { id: 0, sequence: 0 }
        .message(0)
        .encode()
        .expect("short");
    let mut filled = 0;
    loop {
        match atomos_syscall::net::sendmsg(
            &connection,
            &pong,
            &[],
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        ) {
            Ok(written) => {
                assert_eq!(written, pong.len(), "a message written whole");
                filled += 1;
            }
            Err(Errno::AGAIN) => break,
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
    let unwritten = connection.bind_client(36, Duration::ZERO);
    assert!(
        matches!(unwritten, Err(Error::TimedOut(Duration::ZERO))),
        "{unwritten:?}"
    );
    told.send(filled).expect("the fake waits");
    let client = connection.bind_client(36, ANSWER).expect("bound");
    assert_eq!(client.global(), 36);
    drop(connection);
    fake.ended();
}

/// A connection started on `fake`, its registry read whole: the sequence
/// of the sync that ended it.
fn started(fake: &Fake) -> (Connection, i32) {
    let (mut connection, registry) =
        Connection::start(fake.directory(), SOCKET, &Properties::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    loop {
        match connection.receive(ANSWER) {
            Ok(Some(Event::Done { id: 0, sequence })) if sequence == registry => break,
            Ok(Some(_)) => {}
            other => panic!("the registry's end: {other:?}"),
        }
    }
    (connection, registry)
}

/// `message` as its bytes.
fn encoded(message: &atomos_pipewire::message::Message) -> Vec<u8> {
    message
        .encode()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The connection's descriptor waited on until something came.
fn readable(connection: &Connection) {
    assert!(
        atomos_testkit::peers::readable_within(connection, ANSWER),
        "nothing came"
    );
}

/// Verifies: REQ-PIPEWIRE-16. Technique: scenario. Oracle: specification
/// (`protocol.dox`: each posted call laid out as its waiting form).
#[test]
fn posted_calls_wait_for_nothing_and_are_laid_out_as_the_waiting_ones() {
    let fake = Fake::serve(|peer| {
        let mut globals = graph();
        globals.push(global(
            41,
            "PipeWire:Interface:Metadata",
            &[("metadata.name", "default")],
        ));
        peer.welcome(&globals);
        // The node bound and its Props enumerated and set; the metadata
        // bound and a key set; a sync; the node let go of.
        let bound = peer.method(2, 1);
        assert_eq!(bound[0], Value::Int(31));
        let Value::Int(node) = bound[3] else {
            panic!("no proxy id: {bound:?}");
        };
        let node = node.cast_unsigned();
        let asked = peer.method(node, 2);
        assert_eq!(asked[1], Value::Id(2), "Props");
        let set = peer.method(node, 3);
        assert_eq!(set[0], Value::Id(2), "Props");
        let bound = peer.method(2, 1);
        assert_eq!(bound[0], Value::Int(41));
        let Value::Int(metadata) = bound[3] else {
            panic!("no proxy id: {bound:?}");
        };
        let key = peer.method(metadata.cast_unsigned(), 1);
        assert_eq!(
            key[1],
            common::fake::string("default.configured.audio.sink")
        );
        peer.synchronise(Footer::default());
        assert_eq!(peer.method(0, 7), vec![Value::Int(word(node))]);
        peer.send(&event(0, 4, vec![Value::Int(word(node))]));
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let (mut connection, _) = started(&fake);
    let node = connection.post_bind(31).expect("bound");
    let sequence = connection.post_enum_params(&node, 2).expect("asked");
    let props = atomos_pipewire::param::Props {
        mute: Some(true),
        ..atomos_pipewire::param::Props::default()
    };
    let set = connection
        .post_set_param(&node, 2, &props.value())
        .expect("set");
    assert_ne!(set, sequence, "a message's sequence, not the answer's");
    let metadata = connection.post_bind(41).expect("bound");
    let key = connection
        .post_set_metadata(
            &metadata,
            0,
            &"default.configured.audio.sink".parse().expect("a key"),
            Some((
                &"Spa:String:JSON".parse().expect("a type"),
                &r#"{"name":"x"}"#.parse().expect("a value"),
            )),
        )
        .expect("set");
    assert!(key > set);
    let synced = connection.post_sync().expect("posted");
    assert!(!connection.wants_write(), "all of it written");
    loop {
        match connection.receive(ANSWER) {
            Ok(Some(Event::Done { id: 0, sequence })) if sequence == synced => break,
            Ok(Some(_)) => {}
            other => panic!("the sync's end: {other:?}"),
        }
    }
    connection.post_release(node).expect("let go of");
    // Its id given back before the sync after it is done.
    connection.roundtrip(ANSWER).expect("done");
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-16. Technique: boundary (the queue's bound).
/// Oracle: specification (`MOST_QUEUED`).
#[test]
fn a_daemon_that_reads_nothing_ends_the_posted_calls_past_the_queue() {
    let (read, reading) = std::sync::mpsc::channel::<()>();
    let fake = Fake::serve(move |peer| {
        peer.welcome(&graph());
        // Nothing read until the client has failed.
        let _ = reading.recv_timeout(ANSWER);
    });
    let (mut connection, _) = started(&fake);
    let failed = loop {
        match connection.post_sync() {
            Ok(_) => {}
            Err(error) => break error,
        }
    };
    assert!(connection.wants_write(), "the socket full");
    assert!(
        matches!(failed, Error::Backlog(queued) if queued > MOST_QUEUED - 64),
        "{failed:?}"
    );
    // A waiting call waits for what is queued first: past its deadline,
    // it ends as one the daemon did not answer.
    assert!(
        matches!(
            connection.roundtrip(Duration::from_millis(200)),
            Err(Error::TimedOut(_))
        ),
        "the queue is written first"
    );
    // Written as far as it goes, and never more than the bound.
    connection.flush().expect("as far as the socket takes it");
    let _ = read.send(());
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-16. Technique: state transition (a queue the
/// socket takes while a waiting call waits). Oracle: specification.
#[test]
fn a_waiting_call_waits_for_the_queue_the_daemon_reads_then_for_its_answer() {
    let (count, counted) = std::sync::mpsc::channel::<usize>();
    let fake = Fake::serve(move |peer| {
        peer.welcome(&graph());
        // Nothing read until the socket is full.
        let posted = counted
            .recv_timeout(ANSWER)
            .expect("the posted calls counted");
        for _ in 0..posted {
            peer.method(0, 2);
        }
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let (mut connection, _) = started(&fake);
    let mut posted = 0;
    while !connection.wants_write() {
        connection.post_sync().expect("queued");
        posted += 1;
    }
    count.send(posted).expect("the daemon waits");
    connection
        .roundtrip(ANSWER)
        .expect("the queue written, then the call answered");
    assert!(!connection.wants_write());
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-16. Technique: boundary (a flood past the most
/// one call reads). Oracle: specification (`MOST_PAST`, `MOST_EVENTS`).
#[test]
fn a_daemon_that_never_stops_sending_holds_a_posted_reader_a_bounded_while() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        // Twice as many messages as one call reads past its deadline of
        // those the connection passes over -- `Done`s of no object --,
        // then one more global than a session takes in one serve.
        let mut flood = Vec::new();
        for _ in 0..MOST_PAST * 2 {
            flood.extend(encoded(&event(0, 1, vec![Value::Int(-1), Value::Int(0)])));
        }
        for id in 0..=MOST_EVENTS {
            let id = 100 + u32::try_from(id).expect("few");
            flood.extend(encoded(&global(id, "PipeWire:Interface:Node", &[])));
        }
        peer.send_bytes(&flood);
        assert!(peer.closed());
    });
    let (mut connection, registry) = started(&fake);
    readable(&connection);
    assert_eq!(connection.receive(Duration::ZERO).ok().flatten(), None);
    assert!(connection.pending(), "the rest waits, whole");
    assert_eq!(connection.receive(Duration::ZERO).ok().flatten(), None);
    // The globals: a session takes as many as it may, and the rest at its
    // next serve.
    let mut session = Session::new(registry);
    let nodes = |connection: &Connection| connection.registry().of(Interface::Node).count();
    session.serve(&mut connection).expect("served");
    assert_eq!(nodes(&connection), 1 + MOST_EVENTS, "one global left");
    session.serve(&mut connection).expect("served");
    assert_eq!(nodes(&connection), 1 + MOST_EVENTS + 1);
    drop(connection);
    fake.ended();
}

/// Verifies: REQ-PIPEWIRE-16. Technique: fault-injection (the daemon gone
/// under posted calls). Oracle: observation.
#[test]
fn a_posted_call_to_a_daemon_gone_ends_the_connection_and_binds_nothing() {
    let fake = Fake::serve(|peer| peer.welcome(&graph()));
    let (mut connection, _) = started(&fake);
    fake.ended();
    readable(&connection);
    let failed = connection.post_sync();
    assert!(matches!(failed, Err(Error::Closed)), "{failed:?}");
    let failed = connection.post_bind(31);
    assert!(matches!(failed, Err(Error::Broken)), "{failed:?}");
}

/// Verifies: REQ-PIPEWIRE-17, REQ-PIPEWIRE-18. Technique: scenario (a
/// change refused). Oracle: specification (`Core::Error` names the
/// message's sequence).
#[test]
fn a_change_the_daemon_refuses_is_handed_back_by_the_session() {
    let fake = Fake::serve(|peer| {
        let mut globals = graph();
        globals.push(global(
            40,
            "PipeWire:Interface:Node",
            &[("media.class", "Audio/Sink"), ("node.name", "speakers")],
        ));
        peer.welcome(&globals);
        let Value::Int(node) = peer.method(2, 1)[3] else {
            panic!("no proxy id");
        };
        let node = node.cast_unsigned();
        // Its information: its properties and its Props, readable and
        // writable.
        peer.send(&event(
            node,
            0,
            vec![
                Value::Int(40),
                Value::Int(0),
                Value::Int(1),
                Value::Long(0b1_1000),
                Value::Int(0),
                Value::Int(0),
                Value::Id(2),
                Value::None,
                common::fake::dictionary(&[
                    ("media.class", "Audio/Sink"),
                    ("node.name", "speakers"),
                ]),
                Value::Struct(vec![Value::Int(1), Value::Id(2), Value::Int(0b110)]),
            ],
        ));
        let asked = peer.method(node, 2);
        let props = atomos_pipewire::param::Props {
            mute: Some(false),
            channel_volumes: Some(vec![1.0, 1.0]),
            ..atomos_pipewire::param::Props::default()
        };
        peer.send(&event(
            node,
            1,
            vec![
                asked[0].clone(),
                Value::Id(2),
                Value::Int(0),
                Value::Int(1),
                props.value(),
            ],
        ));
        peer.synchronise(Footer::default());
        // The muting refused, by its message's sequence.
        let set = peer.message();
        assert_eq!((set.id, set.opcode), (node, 3));
        peer.send(&refusal_of(node, set.sequence, -2, "no such node"));
        peer.synchronise(Footer::default());
        assert!(peer.closed());
    });
    let (mut connection, registry) =
        Connection::start(fake.directory(), SOCKET, &Properties::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut session = Session::new(registry);
    served(&mut connection, &mut session, &|session, _| {
        session.sound().is_some()
    });
    session
        .change(
            &mut connection,
            &atomos_pipewire::sound::Change::Mute(
                atomos_pipewire::sound::Direction::Output,
                "speakers".to_owned(),
                true,
            ),
        )
        .expect("written");
    let refused = served(&mut connection, &mut session, &|_, refused| {
        !refused.is_empty()
    });
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].result, -2);
    served(&mut connection, &mut session, &|session, _| {
        session.answered()
    });
    drop(connection);
    fake.ended();
}

/// `session` served on `connection` until `done` says so of it and of what
/// a serve handed back: what that serve handed back.
fn served(
    connection: &mut Connection,
    session: &mut Session,
    done: &dyn Fn(&Session, &[Refusal]) -> bool,
) -> Vec<Refusal> {
    let deadline = std::time::Instant::now() + ANSWER;
    loop {
        let refused = session.serve(connection).expect("served");
        if done(session, &refused) {
            return refused;
        }
        assert!(std::time::Instant::now() < deadline, "in vain");
        readable(connection);
    }
}

/// Verifies: REQ-PIPEWIRE-8. Technique: boundary. Oracle: specification.
#[test]
fn a_message_read_whole_is_handed_on_past_the_deadline_after_one_passed_over() {
    let fake = Fake::serve(|peer| {
        peer.welcome(&graph());
        // The sync's end, an event of an object the client never bound and
        // a global, in one write: the client reads them in one read, and
        // the socket has nothing more to say of them.
        let sync = peer.method(0, 2);
        let mut bytes = event(0, 1, vec![Value::Int(0), sync[1].clone()])
            .encode()
            .expect("short");
        bytes.extend(event(99, 1, vec![Value::Int(40)]).encode().expect("short"));
        bytes.extend(
            global(40, "PipeWire:Interface:Node", &[])
                .encode()
                .expect("short"),
        );
        peer.send_bytes(&bytes);
        assert!(peer.closed());
    });
    let mut connection = fake.opened();
    while connection
        .receive(Duration::ZERO)
        .expect("received")
        .is_some()
    {}
    connection.roundtrip(ANSWER).expect("synchronised");
    // No time to wait: what was read is taken in all the same, past the
    // one passed over.
    let event = connection.receive(Duration::ZERO).expect("received");
    assert!(
        matches!(event, Some(Event::Global(ref global)) if global.id == 40),
        "{event:?}"
    );
    drop(connection);
    fake.ended();
}
