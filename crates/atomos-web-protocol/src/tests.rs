// SPDX-License-Identifier: Apache-2.0

//! The protocol's tests: every message of each kind written and read back,
//! the bounds of the schema held both ways, the seam's greeting and its
//! descriptors, and the vectors of the differential test against the
//! engine host's generated C++, which this module writes.

use std::fmt::Debug;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use atomos_cbor::{Form, Value};
use atomos_confinement::channel::{self, Breach as ChannelBreach};
use atomos_confinement::sealed;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{MemfdFlags, OFlags, fcntl_getfl, fcntl_setfl, memfd_create};
use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{any, prop_assert_eq, proptest};

use crate::generated::tests::{Drawn, Each};
use crate::seam::{self, Error, Greeting, Stage};
use crate::wire::{self, Breach, Item, Malformed, Reach, SealedFile, Socket, Source, Unwritable};
use crate::{
    Command, Event, FaviconChanged, HelloEngine, HelloSurface, History, Load, MOST_MESSAGE,
    SCHEMA_DIGEST, Transition,
};

/// `message` written and read back: the same value, naming as many
/// descriptors, in no more bytes than its type's most.
fn read_back<T: Item + PartialEq + Debug>(message: &T) -> usize {
    let encoded = wire::encode(message).expect("a message drawn within its bounds is written");
    assert!(
        encoded.bytes.len() <= T::MOST,
        "{message:?} took {} bytes",
        encoded.bytes.len()
    );
    let decoded = wire::decode::<T>(&encoded.bytes).expect("what was written is read");
    assert_eq!(&decoded.value, message);
    assert_eq!(decoded.descriptors, encoded.descriptors);
    encoded.bytes.len()
}

/// One message of each kind of `T`, drawn from `seed` as `reach` says.
fn each<T: Each>(seed: u64, reach: Reach) -> Vec<T> {
    T::each(&mut Source::new(seed, reach))
}

/// Verifies: REQ-WEBPROTOCOL-5. Technique: partition. Oracle: relation.
/// The codec writes and reads every message of the schema.
#[test]
fn every_message_of_each_kind_is_read_back_as_it_was_written() {
    for seed in 0..16 {
        for reach in [Reach::Short, Reach::Longest] {
            for command in each::<Command>(seed, reach) {
                read_back(&command);
            }
            for event in each::<Event>(seed, reach) {
                read_back(&event);
            }
        }
    }
}

/// Verifies: REQ-WEBPROTOCOL-5. Technique: exhaustive. Oracle: specification.
/// Each side's kinds are numbered 0, 1, 2 ... in the schema's order, none
/// left out, and the PKI metadata is among the surface's commands.
#[test]
fn each_side_s_kinds_are_numbered_in_order() {
    let kinds = |written: Vec<Vec<u8>>| -> Vec<u64> {
        written
            .iter()
            .map(|bytes| {
                let admission = atomos_cbor::Admission {
                    depth: 16,
                    length: MOST_MESSAGE,
                    tags: &[],
                    floats: false,
                    form: Some(Form::Deterministic),
                };
                let decoded = atomos_cbor::read(bytes, &admission).expect("CBOR");
                let Some([Value::Integer(kind), ..]) = decoded.value.as_array() else {
                    panic!("a message is an array that begins with its kind");
                };
                u64::try_from(kind.value()).expect("a kind is no negative number")
            })
            .collect()
    };
    let commands = each::<Command>(1, Reach::Short);
    let events = each::<Event>(1, Reach::Short);
    for found in [
        kinds(commands.iter().map(written_message).collect()),
        kinds(events.iter().map(written_message).collect()),
    ] {
        let counted: Vec<u64> = (0..).take(found.len()).collect();
        assert_eq!(found, counted);
    }
    let names: Vec<String> = commands.iter().map(kind_name).collect();
    assert!(names.iter().any(|name| name == "PkiMetadata"), "{names:?}");
}

/// Verifies: REQ-WEBPROTOCOL-2, REQ-WEBPROTOCOL-4. Technique: boundary. Oracle: specification.
/// No message takes more than one record of 64 KiB; a record of exactly
/// 64 KiB is read and refused as no message, and one a byte longer refused
/// by the channel.
#[test]
fn the_longest_message_fits_one_record_and_a_longer_record_is_refused() {
    let longest = each::<Command>(7, Reach::Longest)
        .iter()
        .map(read_back)
        .chain(each::<Event>(7, Reach::Longest).iter().map(read_back))
        .max()
        .unwrap_or(0);
    assert!(longest <= MOST_MESSAGE, "{longest} bytes");
    assert!(
        longest > MOST_MESSAGE / 2,
        "the longest message is near the bound: {longest}"
    );
    // The generator's bound is the schema's: no message of either side
    // may take more than one record.
    for most in [Command::MOST, Event::MOST] {
        assert!(most <= MOST_MESSAGE, "{most}");
    }
    let (surface, engine) = greeted();
    let engine = OwnedFd::from(engine);
    // A record of exactly the bound passes the channel, and is read as no
    // message: no message of either side takes that much.
    sendmsg(&engine, &vec![0x80; MOST_MESSAGE], &[], SendFlags::NOSIGNAL).expect("sent");
    assert!(matches!(surface.receive(), Err(Error::Malformed(_))));
    sendmsg(
        &engine,
        &vec![0x80; MOST_MESSAGE + 1],
        &[],
        SendFlags::NOSIGNAL,
    )
    .expect("sent");
    assert!(matches!(
        surface.receive(),
        Err(Error::Channel(channel::Error::Breach(ChannelBreach::Oversized { length, longest })))
            if length == MOST_MESSAGE + 1 && longest == MOST_MESSAGE
    ));
}

/// The bytes of `value` in the deterministic form.
fn written(value: &Value) -> Vec<u8> {
    atomos_cbor::write(value, Form::Deterministic).expect("written")
}

/// A `load`'s value: its kind, the tab, the URL and the transition.
fn load_value(tab: u64, url: &str, transition: u64) -> Value {
    Value::Array(vec![
        Value::from(10_u64),
        Value::from(tab),
        Value::from(url),
        Value::from(transition),
    ])
}

/// What reading `bytes` as a command refuses.
fn refusal(bytes: &[u8]) -> Malformed {
    wire::decode::<Command>(bytes).expect_err("refused")
}

/// Verifies: REQ-WEBPROTOCOL-4. Technique: partition. Oracle: specification.
/// The surface reads the engine's messages as untrusted; every bound and kind
/// is checked.
#[test]
fn a_message_that_breaks_the_schema_is_refused_at_the_member_it_breaks() {
    let shape = |at, what| Malformed::Shape { at, what };
    assert!(wire::decode::<Command>(&written(&load_value(1, "https://example.org/", 0))).is_ok());
    assert_eq!(
        refusal(&written(&Value::Array(vec![Value::from(99_u64)]))),
        shape("command", Breach::Kind(99))
    );
    assert_eq!(
        refusal(&written(&Value::Array(vec![
            Value::from(10_u64),
            Value::from(1_u64)
        ]))),
        shape("load", Breach::Members { count: 4, found: 2 })
    );
    assert_eq!(
        refusal(&written(&load_value(0, "https://example.org/", 0))),
        shape("load.tab", Breach::Range)
    );
    assert_eq!(
        refusal(&written(&load_value(1, &"a".repeat(16_385), 0))),
        shape("load.url", Breach::Length)
    );
    assert_eq!(
        refusal(&written(&load_value(1, "https://example.org/", 9))),
        shape("transition", Breach::Value(9))
    );
    let mut wrong_type = load_value(1, "x", 0);
    if let Value::Array(members) = &mut wrong_type {
        members[2] = Value::Bool(true);
    }
    assert_eq!(
        refusal(&written(&wrong_type)),
        shape("load.url", Breach::Type)
    );
    assert_eq!(
        refusal(&written(&Value::from(10_u64))),
        shape("command", Breach::Type)
    );
    assert_eq!(
        refusal(&written(&Value::Array(Vec::new()))),
        shape("command", Breach::Type)
    );
    let out_of_turn = Value::Array(vec![
        Value::from(7_u64),
        Value::from(1_u64),
        Value::from(1_u64),
    ]);
    assert_eq!(
        wire::decode::<Event>(&written(&out_of_turn)).expect_err("refused"),
        shape("favicon-changed.picture", Breach::Descriptor)
    );
    let kind_out_of_place = Value::Array(vec![Value::from(11_u64), Value::from(1_u64)]);
    assert_eq!(
        wire::decode::<crate::Back>(&written(&kind_out_of_place)).map(|_| ()),
        Ok(())
    );
    assert_eq!(
        wire::decode::<crate::Forward>(&written(&kind_out_of_place)).expect_err("refused"),
        shape("forward", Breach::Kind(11))
    );
}

/// Verifies: REQ-WEBPROTOCOL-4. Technique: partition. Oracle: specification.
/// One way of writing each value; no float, tag or trailing byte.
#[test]
fn bytes_that_are_no_deterministic_cbor_are_refused_before_their_shape() {
    let back = written(&Value::Array(vec![Value::from(11_u64), Value::from(1_u64)]));
    assert!(wire::decode::<Command>(&back).is_ok());
    let longer_head = [0x82, 0x18, 0x0b, 0x01];
    let mut trailing = back.clone();
    trailing.push(0);
    let float = written(&Value::Array(vec![
        Value::from(11_u64),
        Value::from(1.5_f64),
    ]));
    let tag = [0x82, 0x0b, 0xc1, 0x01];
    let deep = [0x81; 64];
    let cases: [&[u8]; 7] = [&longer_head, &trailing, &float, &tag, &deep, &[0xff], &[]];
    for bytes in cases {
        assert!(
            matches!(refusal(bytes), Malformed::Cbor(_)),
            "{bytes:02x?}: {:?}",
            refusal(bytes)
        );
    }
}

/// Verifies: REQ-WEBPROTOCOL-4. Technique: boundary. Oracle: specification.
/// The surface sends nothing the schema refuses.
#[test]
fn a_message_that_breaks_a_bound_is_not_written() {
    let unwritable = |command: &Command| wire::encode(command).expect_err("refused");
    let load = |tab, url: &str| {
        Command::Load(Load {
            tab,
            url: url.to_owned(),
            transition: Transition::Link,
        })
    };
    assert!(wire::encode(&load(1, &"a".repeat(16_384))).is_ok());
    assert_eq!(
        unwritable(&load(1, &"a".repeat(16_385))),
        Unwritable {
            at: "load.url",
            what: Breach::Length
        }
    );
    assert_eq!(
        unwritable(&load(0, "")),
        Unwritable {
            at: "load.tab",
            what: Breach::Range
        }
    );
    let favicon = Event::FaviconChanged(FaviconChanged {
        tab: 1,
        picture: Some(SealedFile(1)),
    });
    assert_eq!(
        wire::encode(&favicon).expect_err("refused"),
        Unwritable {
            at: "favicon-changed.picture",
            what: Breach::Descriptor
        }
    );
    let files = Command::FileChoice(crate::FileChoice {
        request: 1,
        files: vec!["/a".to_owned(); 49],
    });
    assert_eq!(
        unwritable(&files),
        Unwritable {
            at: "file-choice.files",
            what: Breach::Length
        }
    );
    assert_eq!(
        wire::write_integer(i128::from(u64::MAX), 0, i128::from(u64::MAX), "beyond"),
        Err(Unwritable {
            at: "beyond",
            what: Breach::Range
        })
    );
    assert_eq!(
        wire::read_bytes(&Value::from(&[0_u8; 33][..]), 32, 32, "schema"),
        Err(Malformed::Shape {
            at: "schema",
            what: Breach::Length
        })
    );
    assert_eq!(
        wire::read_list(&Value::from(1_u64), 0, 1, "list", |_| Ok(())),
        Err(Malformed::Shape {
            at: "list",
            what: Breach::Type
        })
    );
    assert_eq!(
        wire::read_list(
            &Value::Array(vec![Value::Null; 2]),
            0,
            1,
            "list",
            |_| Ok(())
        ),
        Err(Malformed::Shape {
            at: "list",
            what: Breach::Length
        })
    );
    assert_eq!(
        wire::read_integer::<u8>(&Value::from(300_u64), 0, 1000, "narrow"),
        Err(Malformed::Shape {
            at: "narrow",
            what: Breach::Range
        })
    );
    assert_eq!(
        wire::unwritten(atomos_cbor::Error::new(0, atomos_cbor::Fault::CutShort)),
        Unwritable {
            at: "the message",
            what: Breach::Type
        }
    );
}

/// Verifies: REQ-WEBPROTOCOL-4. Technique: boundary. Oracle: specification.
/// A byte string is written only within its bounds: the schema's digest of
/// 32 bytes is written, and one byte more is refused at the member, its
/// length the breach.
#[test]
fn a_byte_string_past_its_bound_is_not_written() {
    assert_eq!(
        wire::write_bytes(&[0_u8; 32], 32, 32, "schema"),
        Ok(Value::from(&[0_u8; 32][..]))
    );
    assert_eq!(
        wire::write_bytes(&[0_u8; 33], 32, 32, "schema"),
        Err(Unwritable {
            at: "schema",
            what: Breach::Length
        })
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-WEBPROTOCOL-5. Technique: property. Oracle: relation.
    /// The codec is one way of writing each value.
    #[test]
    fn every_drawn_message_is_read_back_as_it_was_written(seed in any::<u64>()) {
        for reach in [Reach::Short, Reach::Longest] {
            let command = Command::drawn(&mut Source::new(seed, reach));
            let event = Event::drawn(&mut Source::new(seed, reach));
            let encoded = wire::encode(&command).expect("written");
            prop_assert_eq!(wire::decode::<Command>(&encoded.bytes).map(|read| read.value), Ok(command));
            let encoded = wire::encode(&event).expect("written");
            prop_assert_eq!(wire::decode::<Event>(&encoded.bytes).map(|read| read.value), Ok(event));
        }
        let history = History::drawn(&mut Source::new(seed, Reach::Short));
        read_back(&history);
    }

    /// Verifies: REQ-WEBPROTOCOL-4, REQ-WEBPROTOCOL-5. Technique: property. Oracle: invariant.
    /// The reader of untrusted messages is total, and what it reads has one
    /// encoding.
    #[test]
    fn decoding_any_bytes_ends_and_a_message_read_is_written_as_it_came(
        bytes in proptest::collection::vec(any::<u8>(), 0..256)
    ) {
        if let Ok(read) = wire::decode::<Event>(&bytes) {
            prop_assert_eq!(wire::encode(&read.value).map(|written| written.bytes), Ok(bytes));
        }
    }
}

/// A digest of another schema.
fn other_digest() -> Vec<u8> {
    let mut other = SCHEMA_DIGEST.to_vec();
    other[0] ^= 1;
    other
}

/// `bytes` sent on `raw` as one record, `descriptors` beside it: a peer
/// that writes its records itself.
fn put(raw: &OwnedFd, bytes: &[u8], descriptors: &[BorrowedFd<'_>]) {
    sendmsg(raw, bytes, descriptors, SendFlags::NOSIGNAL).expect("sent");
}

/// Verifies: REQ-WEBPROTOCOL-6. Technique: state-transition. Oracle: specification.
/// A schema hash mismatch is refused, both ways: each end's greeting, its
/// steps taken in turn, passes with a peer of this schema and refuses a
/// hello of another, another first message and a peer gone.
#[test]
fn the_greeting_compares_the_schema_s_digest_before_anything_else() {
    let (surface, engine) = seam::pair().expect("a seam");
    surface.send_hello(None).expect("sent");
    assert!(engine.read_hello().expect("read").is_none(), "no display");
    engine.send_hello("159.0.8154.112").expect("sent");
    assert_eq!(surface.read_hello().expect("read"), "159.0.8154.112");
    assert_eq!(surface.stage(), Stage::Greeted);
    assert_eq!(engine.stage(), Stage::Greeted);

    let hello_surface = |schema: Vec<u8>| {
        written_message(&Event::HelloSurface(HelloSurface {
            schema,
            engine: "x".to_owned(),
        }))
    };
    let ready = written_message(&Event::WindowReady(crate::WindowReady { window: 1 }));
    for (first, refusal) in [
        (Some(hello_surface(other_digest())), Greeting::Schema),
        (Some(ready), Greeting::Other),
        (None, Greeting::Other),
    ] {
        let (surface, engine) = seam::pair().expect("a seam");
        let engine = OwnedFd::from(engine);
        surface.send_hello(None).expect("sent");
        if let Some(first) = &first {
            put(&engine, first, &[]);
        } else {
            drop(engine);
            assert!(matches!(
                surface.read_hello(),
                Err(Error::Closed | Error::Channel(_))
            ));
            assert_eq!(surface.stage(), Stage::Refused);
            continue;
        }
        assert!(
            matches!(surface.read_hello(), Err(Error::Greeting(found)) if found == refusal),
            "{refusal:?}"
        );
        assert_eq!(surface.stage(), Stage::Refused);
    }

    let hello_engine = |schema: Vec<u8>| {
        written_message(&Command::HelloEngine(HelloEngine {
            schema,
            display: None,
        }))
    };
    for (first, refusal) in [
        (Some(hello_engine(other_digest())), Greeting::Schema),
        (
            Some(written_message(&Command::Quit(crate::Quit))),
            Greeting::Other,
        ),
        (None, Greeting::Other),
    ] {
        let (surface, engine) = seam::pair().expect("a seam");
        let surface = OwnedFd::from(surface);
        let Some(first) = first else {
            drop(surface);
            assert!(matches!(engine.read_hello(), Err(Error::Closed)));
            assert_eq!(engine.stage(), Stage::Refused);
            continue;
        };
        put(&surface, &first, &[]);
        assert!(
            matches!(engine.read_hello(), Err(Error::Greeting(found)) if found == refusal),
            "{refusal:?}"
        );
        assert!(matches!(engine.send_hello("x"), Err(Error::Refused)));
    }
}

/// Verifies: REQ-WEBPROTOCOL-6. Technique: state-transition. Oracle: specification.
/// A refused greeting is final: an engine that sends a hello of another
/// schema and then one of this schema is not taken by a surface that reads
/// again, and a refused end neither greets, sends nor reads any more.
#[test]
fn a_refused_greeting_is_never_taken_again() {
    let (surface, engine) = seam::pair().expect("a seam");
    let engine = OwnedFd::from(engine);
    surface.send_hello(None).expect("sent");
    for schema in [other_digest(), SCHEMA_DIGEST.to_vec()] {
        let hello = Event::HelloSurface(HelloSurface {
            schema,
            engine: "x".to_owned(),
        });
        put(&engine, &written_message(&hello), &[]);
    }
    assert!(matches!(
        surface.read_hello(),
        Err(Error::Greeting(Greeting::Schema))
    ));
    assert!(matches!(surface.read_hello(), Err(Error::Refused)));
    assert!(matches!(surface.send_hello(None), Err(Error::Refused)));
    let quit = Command::Quit(crate::Quit);
    assert!(matches!(surface.send(&quit, &[]), Err(Error::Refused)));
    assert!(matches!(surface.receive(), Err(Error::Refused)));
    assert_eq!(surface.stage(), Stage::Refused);
}

/// Verifies: REQ-WEBPROTOCOL-6. Technique: state-transition. Oracle: specification.
/// Each step of the greeting is taken once and in its turn: a hello sent
/// twice, a peer's read before one's own is sent, a step after the
/// greeting passed, each refused before anything is sent or read, the end
/// left where it was.
#[test]
fn each_step_of_the_greeting_is_taken_once_in_its_turn() {
    let (surface, engine) = seam::pair().expect("a seam");
    assert!(matches!(
        surface.read_hello(),
        Err(Error::OutOfTurn(Stage::Fresh))
    ));
    assert!(matches!(
        engine.send_hello("x"),
        Err(Error::OutOfTurn(Stage::Fresh))
    ));
    surface.send_hello(None).expect("sent");
    assert!(matches!(
        surface.send_hello(None),
        Err(Error::OutOfTurn(Stage::HelloSent))
    ));
    assert!(engine.read_hello().expect("read").is_none());
    assert!(matches!(
        engine.read_hello(),
        Err(Error::OutOfTurn(Stage::HelloRead))
    ));
    engine.send_hello("159").expect("sent");
    assert_eq!(surface.read_hello().expect("read"), "159");
    assert!(matches!(
        surface.send_hello(None),
        Err(Error::OutOfTurn(Stage::Greeted))
    ));
    assert!(matches!(
        surface.read_hello(),
        Err(Error::OutOfTurn(Stage::Greeted))
    ));
    assert!(matches!(
        engine.send_hello("159"),
        Err(Error::OutOfTurn(Stage::Greeted))
    ));
    // Nothing was sent out of turn: the next record is the next message.
    let quit = Command::Quit(crate::Quit);
    surface.send(&quit, &[]).expect("sent");
    assert_eq!(
        engine.receive().expect("read").expect("a message").message,
        quit
    );
}

/// Verifies: REQ-WEBPROTOCOL-6. Technique: state-transition. Oracle: specification.
/// An event loop drives the greeting: over a socket that does not wait,
/// the surface's read of the engine host's hello finds nothing yet and may
/// be taken again, its hello sent once, until the hello comes; the wait's
/// deadline is the caller's.
#[test]
fn the_greeting_waits_on_the_caller_s_event_loop_and_never_blocks() {
    let (surface, engine) = seam::pair().expect("a seam");
    let flags = fcntl_getfl(surface.as_fd()).expect("flags");
    fcntl_setfl(surface.as_fd(), flags | OFlags::NONBLOCK).expect("set");
    surface.send_hello(None).expect("sent");
    for _ in 0..2 {
        assert!(matches!(surface.read_hello(), Err(Error::Channel(error)) if error.would_block()));
        assert_eq!(surface.stage(), Stage::HelloSent);
    }
    assert!(engine.read_hello().expect("the one hello").is_none());
    engine.send_hello("159").expect("sent");
    let mut readable = [PollFd::new(&surface, PollFlags::IN)];
    let deadline = Timeout::Answer.duration().into();
    assert_eq!(poll(&mut readable, Some(&deadline)).expect("polled"), 1);
    assert_eq!(surface.read_hello().expect("read"), "159");
}

/// Verifies: REQ-WEBPROTOCOL-6. Technique: state-transition. Oracle: specification.
/// Until the greeting has passed an end neither sends nor reads another
/// message.
#[test]
fn nothing_else_is_sent_or_read_before_the_greeting() {
    let (surface, engine) = seam::pair().expect("a seam");
    let quit = Command::Quit(crate::Quit);
    let ready = Event::WindowReady(crate::WindowReady { window: 1 });
    assert!(matches!(surface.send(&quit, &[]), Err(Error::Ungreeted)));
    assert!(matches!(surface.receive(), Err(Error::Ungreeted)));
    assert!(matches!(engine.send(&ready, &[]), Err(Error::Ungreeted)));
    assert!(matches!(engine.receive(), Err(Error::Ungreeted)));
    surface.send_hello(None).expect("sent");
    assert!(matches!(surface.send(&quit, &[]), Err(Error::Ungreeted)));
    assert!(engine.read_hello().expect("read").is_none());
    assert!(matches!(engine.send(&ready, &[]), Err(Error::Ungreeted)));
    let (surface, engine) = greeted();
    surface.send(&quit, &[]).expect("sent after the greeting");
    let received = engine.receive().expect("received").expect("a message");
    assert_eq!(received.message, quit);
}

/// `message` as the codec writes it.
fn written_message<T: Item>(message: &T) -> Vec<u8> {
    wire::encode(message).expect("written").bytes
}

/// A seam whose two ends have greeted each other.
fn greeted() -> (seam::Surface, seam::Engine) {
    let (surface, engine) = seam::pair().expect("a seam");
    surface.send_hello(None).expect("sent");
    engine.read_hello().expect("read");
    engine.send_hello("159").expect("sent");
    surface.read_hello().expect("read");
    (surface, engine)
}

/// Verifies: REQ-WEBPROTOCOL-7, REQ-WEBPROTOCOL-9. Technique: partition. Oracle: relation.
/// The engine's display travels as a socket and a favicon as a sealed
/// memory file, each beside the message that names it.
#[test]
fn the_engine_s_display_and_a_favicon_travel_as_descriptors_the_message_names() {
    let (surface, engine) = seam::pair().expect("a seam");
    let (display, compositor) = UnixStream::pair().expect("a pair");
    surface.send_hello(Some(display.as_fd())).expect("sent");
    let display = engine.read_hello().expect("read").expect("a display");
    engine.send_hello("159").expect("sent");
    surface.read_hello().expect("read");
    let mut display = UnixStream::from(display);
    display.write_all(b"wl").expect("written");
    let mut came = [0_u8; 2];
    (&compositor).read_exact(&mut came).expect("read");
    assert_eq!(&came, b"wl", "the display is the compositor's connection");
    let picture = sealed::sealed("favicon", b"\x89PNG").expect("sealed");
    let favicon = Event::FaviconChanged(FaviconChanged {
        tab: 3,
        picture: Some(SealedFile(0)),
    });
    engine.send(&favicon, &[picture.as_fd()]).expect("sent");
    let received = surface.receive().expect("received").expect("a message");
    assert_eq!(received.message, favicon);
    let picture = received.descriptors.into_iter().next().expect("a picture");
    assert_eq!(sealed::read(picture, 1 << 20).expect("read"), b"\x89PNG");
}

/// Verifies: REQ-WEBPROTOCOL-7, REQ-WEBPROTOCOL-9. Technique: partition. Oracle: specification.
/// Each descriptor is held to the kind its message names before the
/// message is taken: a memory file the peer may still change, a file that
/// takes no seals and a socket where a sealed file is named are refused at
/// their index, and so is a sealed file where a socket is named.
#[test]
fn a_descriptor_of_another_kind_than_its_message_names_is_refused() {
    let (surface, engine) = greeted();
    let raw = OwnedFd::from(engine);
    let favicon = written_message(&Event::FaviconChanged(FaviconChanged {
        tab: 3,
        picture: Some(SealedFile(0)),
    }));
    let unsealed = memfd_create("unsealed", MemfdFlags::ALLOW_SEALING).expect("made");
    // A memory file made without `MFD_ALLOW_SEALING` holds the one seal
    // against more seals, and none against writing.
    let plain = memfd_create("unsealable", MemfdFlags::empty()).expect("made");
    let (socket, _peer) = UnixStream::pair().expect("a pair");
    for wrong in [unsealed.as_fd(), plain.as_fd(), socket.as_fd()] {
        put(&raw, &favicon, &[wrong]);
        assert!(matches!(
            surface.receive(),
            Err(Error::Unsealed {
                index: 0,
                source: sealed::Error::Unsealed
            })
        ));
    }
    let sealed_file = sealed::sealed("favicon", b"\x89PNG").expect("sealed");
    put(&raw, &favicon, &[sealed_file.as_fd()]);
    assert!(surface.receive().expect("received").is_some());

    let (surface, engine) = seam::pair().expect("a seam");
    let surface = OwnedFd::from(surface);
    let hello = written_message(&Command::HelloEngine(HelloEngine {
        schema: SCHEMA_DIGEST.to_vec(),
        display: Some(Socket(0)),
    }));
    put(&surface, &hello, &[sealed_file.as_fd()]);
    assert!(matches!(
        engine.read_hello(),
        Err(Error::NoSocket {
            index: 0,
            source: channel::Error::NotSocket
        })
    ));
    assert_eq!(engine.stage(), Stage::Refused);
}

/// Verifies: REQ-WEBPROTOCOL-7. Technique: partition. Oracle: specification.
/// A peer can neither slip a descriptor past a message nor name one it did not
/// send.
#[test]
fn descriptors_other_than_the_message_names_are_refused_both_ways() {
    let (surface, engine) = greeted();
    let favicon = Event::FaviconChanged(FaviconChanged {
        tab: 3,
        picture: Some(SealedFile(0)),
    });
    assert!(matches!(
        engine.send(&favicon, &[]),
        Err(Error::Descriptors { named: 1, came: 0 })
    ));
    let extra = sealed::sealed("extra", b"").expect("sealed");
    let quit = Command::Quit(crate::Quit);
    assert!(matches!(
        surface.send(&quit, &[extra.as_fd()]),
        Err(Error::Descriptors { named: 0, came: 1 })
    ));
    let raw = OwnedFd::from(engine);
    let named = wire::encode(&favicon).expect("written");
    sendmsg(&raw, &named.bytes, &[], SendFlags::NOSIGNAL).expect("sent");
    assert!(matches!(
        surface.receive(),
        Err(Error::Descriptors { named: 1, came: 0 })
    ));
    let none =
        wire::encode(&Event::WindowReady(crate::WindowReady { window: 2 })).expect("written");
    sendmsg(&raw, &none.bytes, &[extra.as_fd()], SendFlags::NOSIGNAL).expect("sent");
    assert!(matches!(
        surface.receive(),
        Err(Error::Descriptors { named: 0, came: 1 })
    ));
    sendmsg(&raw, &[0xff], &[], SendFlags::NOSIGNAL).expect("sent");
    assert!(matches!(
        surface.receive(),
        Err(Error::Malformed(Malformed::Cbor(_)))
    ));
    let unwritable = Command::Load(Load {
        tab: 0,
        url: String::new(),
        transition: Transition::Typed,
    });
    assert!(matches!(
        surface.send(&unwritable, &[]),
        Err(Error::Unwritable(_))
    ));
    drop(raw);
    assert!(matches!(surface.send(&quit, &[]), Err(Error::Channel(_))));
}

/// Verifies: REQ-WEBPROTOCOL-12. Technique: partition. Oracle: specification.
/// A CTAP PIN and a filled field's value -- the password manager's
/// password -- are printed without their values, alone and inside the
/// message that carries them; the other members are printed.
#[test]
fn a_pin_and_a_filled_value_are_withheld_from_what_debug_prints() {
    let pin = crate::WebauthnPin {
        secret: "4821".to_owned(),
    };
    let field = crate::FieldValue {
        field: 2,
        secret: "correct horse".to_owned(),
    };
    let answer = Command::WebauthnAnswer(crate::WebauthnAnswer {
        request: 7,
        reply: crate::WebauthnReply::WebauthnPin(pin.clone()),
    });
    for (printed, secret) in [
        (format!("{pin:?}"), "4821"),
        (format!("{answer:?}"), "4821"),
        (format!("{field:?}"), "correct horse"),
    ] {
        assert!(printed.contains("<withheld>"), "{printed}");
        assert!(!printed.contains(secret), "{printed}");
    }
    assert!(format!("{field:?}").contains("field: 2"));
}

/// Verifies: REQ-WEBPROTOCOL-8. Technique: partition. Oracle: specification.
/// The engine host's end is the inherited `SOCK_SEQPACKET` socket.
#[test]
fn a_seam_is_made_only_over_a_socket_of_records() {
    let (surface, engine) = seam::pair().expect("a seam");
    let handed = OwnedFd::from(engine);
    let engine = seam::Engine::of(handed).expect("the handed end");
    assert_eq!(
        engine.as_fd().try_clone_to_owned().is_ok(),
        surface.as_fd().try_clone_to_owned().is_ok()
    );
    let (stream, _) = std::os::unix::net::UnixStream::pair().expect("a pair");
    assert!(matches!(
        seam::Surface::of(OwnedFd::from(stream)),
        Err(Error::Channel(channel::Error::NotRecords))
    ));
}

/// A vector of the differential test: the message it is read as, its
/// name, and its bytes.
struct Vector {
    /// `command` or `event`.
    root: &'static str,
    /// Its name.
    name: String,
    /// Its bytes.
    bytes: Vec<u8>,
}

/// The kind's name of `message`, from its debug form: `Load`, `Back`.
fn kind_name<T: Debug>(message: &T) -> String {
    let written = format!("{message:?}");
    written
        .split(|character: char| !character.is_ascii_alphanumeric())
        .find(|word| !word.is_empty())
        .unwrap_or("message")
        .to_owned()
}

/// The vectors the engine host's C++ decodes and encodes again: one
/// message of each kind of each side, drawn short from four seeds.
fn accepted() -> Vec<Vector> {
    let mut vectors = Vec::new();
    for seed in 0..4 {
        for command in each::<Command>(seed, Reach::Short) {
            vectors.push(Vector {
                root: "command",
                name: format!("{} {seed}", kind_name(&command)),
                bytes: wire::encode(&command).expect("written").bytes,
            });
        }
        for event in each::<Event>(seed, Reach::Short) {
            vectors.push(Vector {
                root: "event",
                name: format!("{} {seed}", kind_name(&event)),
                bytes: wire::encode(&event).expect("written").bytes,
            });
        }
    }
    vectors
}

/// The vectors the engine host's C++ refuses: a breach of each kind the
/// Rust reader refuses, each checked to be refused here first.
fn refused() -> Vec<Vector> {
    let load = load_value(1, "https://example.org/", 0);
    let with = |name: &str, value: &Value| (name.to_owned(), written(value));
    let mut cases = vec![
        with("an unknown kind", &Value::Array(vec![Value::from(250_u64)])),
        with(
            "a member too few",
            &Value::Array(vec![Value::from(10_u64), Value::from(1_u64)]),
        ),
        with("a tab of 0", &load_value(0, "https://example.org/", 0)),
        with(
            "a URL one byte past its bound",
            &load_value(1, &"a".repeat(16_385), 0),
        ),
        with(
            "an unknown transition",
            &load_value(1, "https://example.org/", 5),
        ),
        with(
            "a float",
            &Value::Array(vec![Value::from(11_u64), Value::from(1.5_f64)]),
        ),
        with("a map", &Value::Map(atomos_cbor::Map::new())),
    ];
    let mut too_many = load.clone();
    if let Value::Array(members) = &mut too_many {
        members.push(Value::Null);
    }
    cases.push(with("a member too many", &too_many));
    let mut trailing = written(&load);
    trailing.push(0);
    cases.push(("a byte after the message".to_owned(), trailing));
    cases.push((
        "an integer in more bytes than it needs".to_owned(),
        vec![0x82, 0x18, 0x0b, 0x01],
    ));
    cases.push(("a tag".to_owned(), vec![0x82, 0x0b, 0xc1, 0x01]));
    cases.push((
        "an indefinite length".to_owned(),
        vec![0x9f, 0x0b, 0x01, 0xff],
    ));
    let mut vectors = Vec::new();
    for (name, bytes) in cases {
        assert!(
            wire::decode::<Command>(&bytes).is_err(),
            "{name} is refused by the Rust reader"
        );
        vectors.push(Vector {
            root: "command",
            name,
            bytes,
        });
    }
    let out_of_turn = Value::Array(vec![
        Value::from(7_u64),
        Value::from(1_u64),
        Value::from(1_u64),
    ]);
    let bytes = written(&out_of_turn);
    assert!(wire::decode::<Event>(&bytes).is_err());
    vectors.push(Vector {
        root: "event",
        name: "a descriptor out of its turn".to_owned(),
        bytes,
    });
    vectors
}

/// `vectors` as the C++ array `name`.
fn array(name: &str, vectors: &[Vector]) -> String {
    let mut out = format!("constexpr Vector {name}[] = {{\n");
    for vector in vectors {
        let hex = atomos_hexadecimal::encode(&vector.bytes);
        let _ = writeln!(
            out,
            "    {{\"{}\", \"{}\",\n     \"{hex}\"}},",
            vector.root, vector.name
        );
    }
    out.push_str("};\n");
    out
}

/// Verifies: REQ-WEBPROTOCOL-10. Technique: differential. Oracle: approved.
/// The generated C++ codec decodes what the Rust codec writes, and encodes it
/// again to the same bytes; it refuses what the Rust codec refuses.
#[test]
fn the_differential_test_s_vectors_are_what_the_rust_codec_writes() {
    let mut file = String::from(
        "// SPDX-License-Identifier: Apache-2.0\n//\n\
         // @generated by atomos-web-protocol's test\n\
         // the_differential_test_s_vectors_are_what_the_rust_codec_writes.\n\
         // Never edited by hand: ci/generated.tsv names the command that writes it.\n\n\
         // The vectors of the differential test: what the Rust codec writes, which\n\
         // the C++ codec decodes and encodes again to the same bytes, and what\n\
         // the Rust codec refuses, which the C++ codec refuses too.\n\n",
    );
    file.push_str(&array("kAccepted", &accepted()));
    file.push('\n');
    file.push_str(&array("kRefused", &refused()));
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../engine/web/protocol/protocol_vectors.inc"
    );
    atomos_testkit::golden::held(path, file);
}
