// SPDX-License-Identifier: Apache-2.0

//! atomos's own Secret Service driven by what its callers send (§7: every
//! parser boundary; decision 0242): the core every message on the session
//! bus and the provider's own socket reaches, a person's first store
//! behind it, and the input as a run of records -- a caller and the message
//! it sends, or a caller leaving.
//!
//! Every call is answered and every message that is no call is not; every
//! answer and signal is written and read back as a message whose body
//! holds to its signature; the sessions stay within their bound; and every
//! store the service changes is one the provider reads again at its next
//! start, written as the very same bytes -- a store a caller could make
//! that does not read would lose the person's secrets. What the service
//! holds is always what it last kept: a change whose keeping fails is
//! undone and answered as an error.
//!
//! A record is one byte -- its low two bits the caller, two on the session
//! bus and two on the provider's socket, its bit 2 whether the caller is
//! in the Secret portal's front end's unit, its bit 3 whether keeping a
//! change fails while the record is answered, and its high bit a leaving
//! -- and, for a message, its length in two bytes, little-endian, and the
//! message's bytes, as many as there are left. A message that says it
//! carries up to four descriptors is given as many pipes' ends, so that the
//! Secret portal's back end hands its secret out.

use std::cell::{Cell, RefCell};
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use atomos_dbus::message::{Kind, Message};
use atomos_peer::unit::Placement;
use atomos_secret_service::portal::FRONT_END;
use atomos_secret_service::service::{Caller, MOST_SESSIONS, Program, Service};
use atomos_secret_service::store::{self, Store};
use atomos_secret_service::transfer::Peer;

/// The most descriptors a record's message is given.
const MOST_DESCRIPTORS: usize = 4;

/// The time every call is made at, in seconds since the epoch.
const NOW: u64 = 1_766_000_000;

/// The caller a record's low bits name.
fn peer(record: u8) -> Peer {
    match record & 3 {
        0 => Peer::Bus(":1.1".to_owned()),
        1 => Peer::Bus(":1.2".to_owned()),
        2 => Peer::Direct(1),
        _ => Peer::Direct(2),
    }
}

/// `message` written, read back, and its body held to its signature.
fn held(message: &Message) {
    let serial = NonZeroU32::new(1).expect("one is no zero");
    let bytes = message
        .encode(serial)
        .expect("the service's messages are written");
    let read = Message::read(&bytes).expect("what the service writes reads");
    read.check_body()
        .expect("the service's bodies hold to their signatures");
}

/// The program a record's bit 2 names: the portal's front end, or a
/// process outside the person's manager.
fn program(record: u8) -> Program {
    if record & 4 == 0 {
        return Program::Outside;
    }
    Program::Unit(Placement {
        slices: vec![FRONT_END.slice.to_owned()],
        unit: FRONT_END.name.to_owned(),
    })
}

/// One run: the records, one after another, against one service.
fn exercise(data: &[u8]) {
    let first = Store::first(NOW);
    let disk = Rc::new(RefCell::new(first.bytes().expose_secret().clone()));
    let failing = Rc::new(Cell::new(false));
    let keep = {
        let (disk, failing) = (Rc::clone(&disk), Rc::clone(&failing));
        move |bytes: &[u8]| {
            if failing.get() {
                return Err(store::Error::File {
                    doing: "written",
                    path: "secrets.new".into(),
                    source: std::io::Error::other("the disk is full"),
                });
            }
            bytes.clone_into(&mut disk.borrow_mut());
            Ok(())
        }
    };
    let mut service = Service::new(first, keep);
    let mut rest = data;
    while let Some((&record, after)) = rest.split_first() {
        let peer = peer(record);
        if record & 0x80 != 0 {
            service.left(&peer);
            rest = after;
            continue;
        }
        let Some((length, after)) = after.split_first_chunk::<2>() else {
            return;
        };
        let length = usize::from(u16::from_le_bytes(*length)).min(after.len());
        let (bytes, after) = after.split_at(length);
        rest = after;
        let Ok(mut call) = Message::read(bytes) else {
            continue;
        };
        // The descriptors the message says it carries, up to four: pipes'
        // ends whose other ends the run holds while the call is answered,
        // so that the Secret portal's back end hands a secret out.
        let mut readers = Vec::new();
        let declared = usize::try_from(call.unix_fds()).unwrap_or(usize::MAX);
        if declared <= MOST_DESCRIPTORS {
            let mut writers = Vec::new();
            for _ in 0..declared {
                let (reader, writer) = std::io::pipe().expect("a pipe");
                readers.push(reader);
                writers.push(OwnedFd::from(writer));
            }
            call.attach(writers).expect("as many as it says");
        }
        let is_call = call.kind() == Kind::MethodCall;
        let caller = Caller {
            peer,
            program: program(record),
        };
        failing.set(record & 8 != 0);
        let outcome = service.answer(&mut call, &caller, NOW);
        assert_eq!(outcome.reply.is_some(), is_call);
        for message in outcome.reply.iter().chain(&outcome.signals) {
            held(message);
        }
        assert!(service.sessions() <= MOST_SESSIONS);
        // What the service holds is what it last kept, whether the keeping
        // failed or not.
        let holds = service.store().bytes();
        assert_eq!(holds.expose_secret(), &*disk.borrow());
        if outcome.changed {
            let again =
                Store::read(holds.expose_secret()).expect("the store the service makes reads");
            assert_eq!(again.bytes().expose_secret(), holds.expose_secret());
        }
        assert!(!(outcome.changed && outcome.failed.is_some()));
        // A change undone sends nothing out but its refusal.
        assert!(outcome.failed.is_none() || outcome.signals.is_empty());
        drop(readers);
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("drive_secret_service: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
