// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PERM-174, REQ-PERM-177. Technique: fuzz. Oracle:
//! invariant.
//!
//! What every client of the portal reads of the portal's answers (§7:
//! every parser boundary; 04-portalprotocol, decision 0227), the first
//! byte choosing:
//!
//! - `0`: the rest as a D-Bus message, through every reader of an answer
//!   of `atomos-portal-interface`: a request's
//!   `Response` read is one of the three codes the specification names,
//!   read back as itself; a session's `Closed` is read from its details
//!   alone; a session's signal names a session below its root; `ReadAll`'s
//!   namespaces are each a dictionary of results whose appearance, where
//!   it reads, holds an accent within sRGB's range alone; `ReadOne`'s
//!   answer and a `SettingChanged` are a value out of its variant;
//!   `TrashFile`'s answer is one of its two numbers, read back as itself;
//! - `1`: the rest as an object path, through `handle::read` for a
//!   request's and a session's root: a path read back names a caller and a
//!   token that make the same path again.
//!
//! The messages are any connection's on the person's bus: the portal's,
//! and any other's that sends to the client.
//!
//! Checksums: none.

use atomos_dbus::message::Message;
use atomos_portal_interface::handle::{self, Kind};
use atomos_portal_interface::request::{Responded, Response};
use atomos_portal_interface::session::{self, Closed, Told};
use atomos_portal_interface::settings::{self, Appearance, Changed, Namespaces};
use atomos_portal_interface::trash::Trashed;

/// The rest as an answer of the portal's.
fn answer(rest: &[u8]) {
    let Ok(message) = Message::read(rest) else {
        return;
    };
    if let Ok(responded) = Responded::read(&message) {
        assert_eq!(
            Response::read(responded.response.code()),
            Some(responded.response),
            "a response that does not read back as itself"
        );
    }
    if Closed::read(&message).is_ok() {
        assert_eq!(
            message.signature().to_string(),
            "a{sv}",
            "an end read from another shape than a dictionary"
        );
    }
    if let Ok(told) = Told::read(&message) {
        assert!(
            told.session
                .strip_prefix(session::ROOT)
                .is_some_and(|below| below.starts_with('/')),
            "a session's signal of no session: {}",
            told.session
        );
    }
    if let Ok(namespaces) = Namespaces::read(&message) {
        for name in namespaces.names() {
            let Some(settings) = namespaces.namespace(name) else {
                panic!("a namespace named and not answered: {name}");
            };
            if let Ok(appearance) = Appearance::read(settings) {
                assert!(
                    appearance
                        .accent
                        .is_none_or(|rgb| rgb.iter().all(|part| (0.0..=1.0).contains(part))),
                    "an accent outside sRGB's range: {:?}",
                    appearance.accent
                );
            }
        }
    }
    let _ = settings::read_one(&message);
    let _ = Changed::read(&message);
    if let Ok(trashed) = Trashed::read(&message) {
        assert!(trashed.code() <= 1, "a trash answer of no number");
    }
}

/// The rest as a handle's path.
fn path(rest: &[u8]) {
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    for kind in [Kind::Request, Kind::Session] {
        if let Ok((name, token)) = handle::read(kind, text) {
            let again = handle::path(kind, &name, &token).expect("made again");
            assert_eq!(&*again, text, "a path read that is not made again");
        }
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 2 {
        0 => answer(rest),
        _ => path(rest),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
