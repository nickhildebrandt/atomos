// SPDX-License-Identifier: Apache-2.0

//! atomos's own Secret Service driven by what its callers send (§7: every
//! parser boundary; decision 0242): the core every message on the session
//! bus reaches, a person's first store behind it, and the input as a run of
//! records -- a caller and the message it sends, or a caller leaving.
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
//! A record is one byte -- its low two bits the caller, one of four
//! connections to the session bus, its bit 2 whether the caller is a
//! process the provider does not serve, its bit 3 whether keeping a change
//! fails while the record is answered, and its high bit a leaving -- and,
//! for a message, its length in two bytes, little-endian, and the
//! message's bytes, as many as there are left.
//!
//! Checksums: none.

use std::cell::{Cell, RefCell};
use std::num::NonZeroU32;
use std::rc::Rc;

use atomos_dbus::message::{Kind, Message};
use atomos_secret::{KEY, SecretBox};
use atomos_secret_service::service::{Caller, MOST_SESSIONS, Program, Service};
use atomos_secret_service::store::{self, Store};
use atomos_secret_service::transfer::Peer;

/// The time every call is made at, in seconds since the epoch.
const NOW: u64 = 1_766_000_000;

/// The caller a record's low bits name.
fn peer(record: u8) -> Peer {
    Peer(format!(":1.{}", record & 3))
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

/// The program a record's bit 2 names: a process outside the person's
/// manager, or one of another user, whom the provider does not serve.
fn program(record: u8) -> Program {
    if record & 4 == 0 {
        Program::Outside
    } else {
        Program::Unadmitted("another user's".to_owned())
    }
}

/// One run: the records, one after another, against one service.
fn exercise(data: &[u8]) {
    let first = Store::first(NOW);
    let disk = Rc::new(RefCell::new(first.bytes()));
    let failing = Rc::new(Cell::new(false));
    let keep = {
        let (disk, failing) = (Rc::clone(&disk), Rc::clone(&failing));
        move |bytes: &[u8]| {
            if failing.get() {
                return Err(store::Error::File {
                    doing: "written",
                    source: std::io::Error::other("the disk is full"),
                });
            }
            bytes.clone_into(&mut disk.borrow_mut());
            Ok(())
        }
    };
    let mut service = Service::new(first, SecretBox::new(Box::new([1; KEY])), keep);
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
        let Ok(call) = Message::read(bytes) else {
            continue;
        };
        let is_call = call.kind() == Kind::MethodCall;
        let caller = Caller {
            peer,
            program: program(record),
        };
        failing.set(record & 8 != 0);
        let outcome = service.answer(&call, &caller, NOW);
        assert_eq!(outcome.reply.is_some(), is_call);
        for message in outcome.reply.iter().chain(&outcome.signals) {
            held(message);
        }
        assert!(service.sessions() <= MOST_SESSIONS);
        // What the service holds is what it last kept, whether the keeping
        // failed or not.
        let holds = service.store().bytes();
        assert_eq!(holds, *disk.borrow());
        if outcome.changed {
            let again = Store::read(&holds).expect("the store the service makes reads");
            assert_eq!(again.bytes(), holds);
        }
        assert!(!(outcome.changed && outcome.failed.is_some()));
        // A change undone sends nothing out but its refusal.
        assert!(outcome.failed.is_none() || outcome.signals.is_empty());
        // A process the provider does not serve changes nothing.
        assert!(!(outcome.changed && record & 4 != 0));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
