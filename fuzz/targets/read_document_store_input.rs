// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DOC-12. Technique: property. Oracle: invariant.
//! What the document store reads (§7: every parser boundary, decision
//! 0334), the first byte choosing:
//!
//! - an even one: the rest as a FUSE request from `/dev/fuse`
//!   (`include/uapi/linux/fuse.h`), through `protocol::read`: any bytes
//!   read as one request or refused, never a panic. What is refused says
//!   a need beyond what came; what reads holds the header's own numbers,
//!   names without a NUL inside the request, a write's data exactly the
//!   bytes after its argument, a batch's entries within it; a name read is
//!   listed in a `READDIR` reply that never passes the size asked; and a
//!   view answers it over a table of no document with one whole reply --
//!   its length its bytes', its error a refusal or none -- or, for a
//!   request that wants none, nothing;
//! - an odd one: the rest as a D-Bus message, through `request::read`: every
//!   message read is a request or a refusal by one of the four errors'
//!   names, a method's request is the member the message names, and a
//!   request that makes documents names each descriptor the message
//!   carries at most once.
//!
//! The FUSE request is the kernel's, written as any process of the
//! person's that reaches a view asks; the call any client's on the
//! person's bus.

use atomos_dbus::message::Message;
use atomos_document_store::documents::Documents;
use atomos_document_store::protocol::{Listing, Malformed, Operation, REGULAR, read};
use atomos_document_store::request::{self, Request};
use atomos_document_store::view::{VALID, View};

/// The 64-bit number at `at` of `data`, which holds it.
fn word(data: &[u8], at: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&data[at..at + 8]);
    u64::from_ne_bytes(bytes)
}

/// The rest as one FUSE request, answered by a view.
fn fuse(data: &[u8]) {
    let (header, operation) = match read(data) {
        Ok(read) => read,
        Err(Malformed::Short { needed, got }) => {
            assert!(needed > got && got == data.len());
            return;
        }
        Err(Malformed::LengthDiffers { said, got } | Malformed::DataDiffers { said, got }) => {
            assert_ne!(usize::try_from(said).ok(), Some(got));
            return;
        }
        Err(Malformed::BatchCount { count, got }) => {
            assert_ne!(
                usize::try_from(count).ok().map(|count| count * 16),
                Some(got)
            );
            return;
        }
        Err(Malformed::Unterminated) => return,
    };
    assert_eq!(header.unique, word(data, 8));
    assert_eq!(header.node, word(data, 16));
    match &operation {
        Operation::Lookup { name } | Operation::Create { name, .. } => {
            assert!(!name.contains(&0));
            assert!(name.len() < data.len() - 40);
            let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
            let mut listing = Listing::new(size);
            let added = listing.add(header.node, 1, REGULAR, name);
            let reply = listing.reply(header.unique);
            assert!(reply.len() <= 16 + data.len());
            assert_eq!(added, reply.len() > 16);
        }
        Operation::Write { data: written, .. } => {
            assert!(data.len() >= 80 + written.len());
            assert_eq!(&data[80..80 + written.len()], *written);
        }
        Operation::BatchForget { nodes } => {
            assert!(data.len() >= 48 + 16 * nodes.len());
        }
        _ => {}
    }
    let mut view = View::new("org.example.Fuzzed", (1000, 1000), VALID);
    let silent = matches!(
        operation,
        Operation::Forget { .. } | Operation::BatchForget { .. } | Operation::Interrupt { .. }
    );
    match view.answer(&Documents::new(), &header, &operation) {
        None => assert!(silent, "a request answered with nothing"),
        Some(reply) => {
            assert!(!silent, "a request that wants no answer answered");
            assert!(reply.len() >= 16);
            let length = u32::from_ne_bytes([reply[0], reply[1], reply[2], reply[3]]);
            assert_eq!(usize::try_from(length).ok(), Some(reply.len()));
            assert_eq!(word(&reply, 8), header.unique);
            let error = i32::from_ne_bytes([reply[4], reply[5], reply[6], reply[7]]);
            assert!((-511..=0).contains(&error), "an error number {error}");
            assert!(error == 0 || reply.len() == 16, "an error with a payload");
        }
    }
}

/// The rest as a D-Bus message, read as a call to the store.
fn call(rest: &[u8]) {
    let Ok(message) = Message::read(rest) else {
        return;
    };
    let member = message
        .member()
        .map(ToString::to_string)
        .unwrap_or_default();
    let named = match request::read(&message) {
        Request::Refused(name, _) => {
            assert!(
                [
                    request::UNKNOWN_OBJECT,
                    request::UNKNOWN_INTERFACE,
                    request::UNKNOWN_METHOD,
                    request::INVALID_ARGS
                ]
                .contains(&name),
                "a refusal by another name: {name}"
            );
            return;
        }
        Request::Introspect => vec!["Introspect"],
        Request::Get { .. } => vec!["Get"],
        Request::GetAll { .. } => vec!["GetAll"],
        Request::Set => vec!["Set"],
        Request::MountPoint => vec!["GetMountPoint"],
        Request::Add {
            name,
            full,
            descriptors,
            ..
        } => {
            let mut named = descriptors.clone();
            named.sort_unstable();
            named.dedup();
            assert_eq!(named.len(), descriptors.len(), "an index named twice");
            assert!(
                named.iter().all(|index| *index < message.unix_fds()),
                "an index past the {} descriptors carried",
                message.unix_fds()
            );
            vec![match (name.is_some(), full) {
                (false, false) => "Add",
                (true, false) => "AddNamed",
                (false, true) => "AddFull",
                (true, true) => "AddNamedFull",
            }]
        }
        Request::Permissions { revoke, .. } => vec![if revoke {
            "RevokePermissions"
        } else {
            "GrantPermissions"
        }],
        Request::Delete { .. } => vec!["Delete"],
        Request::Lookup { path } => {
            assert!(!std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).contains(&0));
            vec!["Lookup"]
        }
        Request::Info { .. } => vec!["Info"],
        Request::List { .. } => vec!["List"],
        Request::Mount => vec!["Mount"],
    };
    assert!(
        named.contains(&member.as_str()),
        "{member} read as {named:?}"
    );
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    if selector % 2 == 0 {
        fuse(rest);
    } else {
        call(rest);
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_document_store_input: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
