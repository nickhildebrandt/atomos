// SPDX-License-Identifier: Apache-2.0

//! Verifies: R18.2. Technique: syntax. Oracle: invariant.
//!
//! Files' `Find` of the person's search (decision 0205, amended
//! 2026-12-29; roadmap M22.54; §7: every parser boundary): the first byte
//! chooses the side, the rest is a body in D-Bus's marshalling,
//! little-endian. A question (`ssb`), from anyone on the session bus, is
//! read within its bounds or refused, and one read is asked again as the
//! same question; an answer (`basbas`), from whoever holds the service's
//! name, is read within its bounds or refused, never names found or closed
//! in a folder not held, and one read is answered again as the same
//! answer.
//!
//! Its seeds are two questions, answers held whole and cut short with folders
//! closed, one not held, and one not held with names and with a folder closed.
//!
//! Checksums: none.

use std::num::NonZeroU32;

use atomos_dbus::marshalling::{Endianness, decode};
use atomos_dbus::message::Message;
use atomos_dbus::signature::Signature;
use atomos_search_interface::find::{self, FOUND, Find, Found};
use atomos_search_interface::{IDENTIFIER_BYTES, TERM_BYTES};

/// `message` as the bus hands it on: sent by a peer, written, and read.
fn handed_on(message: Message) -> Message {
    let sent = message
        .with_sender(":1.7")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let bytes = sent
        .encode(NonZeroU32::MIN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Message::read(&bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// One run: the body read as the side the first byte names.
fn exercise(data: &[u8]) {
    let Some((&side, body)) = data.split_first() else {
        return;
    };
    let signature = if side == 0 { "ssb" } else { "basbas" };
    let Ok(signature) = Signature::read(signature) else {
        return;
    };
    let Ok(values) = decode(body, signature.types(), Endianness::Little, 0) else {
        return;
    };
    let question = Find {
        folder: "file:///home/a%20person".to_owned(),
        text: "report".to_owned(),
        hidden: false,
    };
    if side == 0 {
        let Ok(asked) = find::read(&values) else {
            return;
        };
        assert!(asked.folder.len() <= IDENTIFIER_BYTES && asked.text.len() <= TERM_BYTES);
        let again = handed_on(
            find::call(&asked).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        );
        assert_eq!(find::read(again.body().unwrap_or(&[])), Ok(asked));
        return;
    }
    let asked = handed_on(
        find::call(&question).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );
    let Ok(answer) = Message::method_return(&asked).and_then(|answer| answer.with_body(values))
    else {
        return;
    };
    let Ok(read) = find::found(&handed_on(answer)) else {
        return;
    };
    if let Found::Held { found, closed, .. } = &read {
        for uris in [found, closed] {
            assert!(uris.len() <= FOUND);
            assert!(uris.iter().all(|uri| uri.len() <= IDENTIFIER_BYTES));
        }
    }
    let again = handed_on(
        find::answer(&asked, &read)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );
    assert_eq!(find::found(&again), Ok(read));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
