// SPDX-License-Identifier: Apache-2.0

//! What the operations service reads (§7: every parser boundary, decision
//! 0335), the first byte choosing:
//!
//! - `0`: the rest as a piece of work's journal, through
//!   `journal::read`: what reads takes no more than the bytes, is the
//!   very bytes it took when its records are framed again, and says a
//!   state or none (`recovery::state`);
//! - `1`: the rest as a D-Bus message an app sends, its body read as a
//!   `Copy`'s, a `Resume`'s and a `Discard`'s arguments: a work read is
//!   one that may start, hands a descriptor for each of its folders and
//!   at most one proof of each kind, and each call reads as itself when
//!   written as an app writes it, its proofs among them;
//! - `2`: the rest as one message a job's helper says on its channel, as
//!   the one channel hands it over (`atomos_fuzz::channel`) and
//!   `Reports` reads it: a report read is no longer than a message
//!   when written again, and reads as itself;
//! - `3`: the rest as one order the service hands its helper, as the
//!   channel hands it over and `Orders` reads it: one read is the very bytes when written again.
//!
//! The journals are the person's own files; the calls come from any app
//! of the person's; the reports from a helper that read files nobody
//! vouches for.
//!
//! Its seeds are a journal of every record, one torn and one of the
//! person's own, the three calls as an app writes them, every report, a
//! request of each operation, and nothing.
//!
//! Checksums: the CRC-32C that frames each record of a journal, recomputed
//! by `checksummed`.

use atomos_confinement::channel::Messages as _;
use atomos_dbus::message::Message;
use atomos_fuzz::channel::framed;
use atomos_operations::interface;
use atomos_operations::journal;
use atomos_operations::proof::PROOFS;
use atomos_operations::recovery;
use atomos_operations::running::{Orders, Reports};
use atomos_operations::work::Kind;

/// `rest` with the CRC-32C of each record's frame taken anew over the
/// payload it frames, up to the first frame whose payload is short: so
/// that the input reaches the records' reader behind the checksum.
fn checksummed(rest: &[u8]) -> Vec<u8> {
    let mut bytes = rest.to_vec();
    let mut at = 0;
    while let Some(head) = bytes.get(at..at + 4) {
        let Ok(length) = usize::try_from(u32::from_le_bytes(head.try_into().expect("four bytes")))
        else {
            break;
        };
        let Some(payload) = bytes.get(at + 8..(at + 8).saturating_add(length)) else {
            break;
        };
        let sum = atomos_checksum::CASTAGNOLI.checksum(payload).to_le_bytes();
        bytes[at + 4..at + 8].copy_from_slice(&sum);
        at += 8 + length;
    }
    bytes
}

/// The rest as a journal.
fn journal(rest: &[u8]) {
    let rest = &checksummed(rest);
    let Ok(read) = journal::read(rest) else {
        return;
    };
    assert!(read.length <= rest.len(), "a journal read past its bytes");
    let framed: Vec<u8> = read
        .records
        .iter()
        .flat_map(|record| record.framed().expect("a record read is framed again"))
        .collect();
    assert_eq!(
        framed.as_slice(),
        &rest[..read.length],
        "a journal framed again differs"
    );
    let _ = recovery::state(&read.records);
}

/// The rest as an app's call.
fn call(rest: &[u8]) {
    let Ok(message) = Message::read(rest) else {
        return;
    };
    let Ok(arguments) = message.body() else {
        return;
    };
    if let Ok((work, handles)) = interface::read(arguments) {
        assert!(
            work.clone().checked().is_ok(),
            "a work read that may not start"
        );
        let Kind::Copy(copy) = &work.kind;
        assert_eq!(
            handles.folders.len(),
            copy.folders().len(),
            "a descriptor read for other than each folder"
        );
        assert!(
            handles.proofs.len() <= PROOFS,
            "more proofs read than kinds"
        );
        assert_eq!(
            interface::read(&interface::written(&work, handles.proofs.len()))
                .map(|(again, read)| (again, read.proofs.len())),
            Ok((work, handles.proofs.len())),
            "a work written again reads as another"
        );
    }
    if let Ok((id, handles)) = interface::resumption(arguments) {
        let counts = (handles.proofs.len(), handles.folders.len());
        assert_eq!(
            interface::resumption(&interface::resumed(&id, counts.0, counts.1))
                .map(|(again, read)| (again, (read.proofs.len(), read.folders.len()))),
            Ok((id, counts)),
            "a resumption written again reads as another"
        );
    }
    if let Ok((id, handles)) = interface::discarding(arguments) {
        let proofs = handles.proofs.len();
        assert_eq!(
            interface::discarding(&interface::discarded(&id, proofs))
                .map(|(again, read)| (again, read.proofs.len())),
            Ok((id, proofs)),
            "a discarding written again reads as another"
        );
    }
}

/// The rest as one message a helper says, on the one channel.
fn report(rest: &[u8]) {
    framed::<Reports>(rest, &[], |read| {
        let Ok(received) = read else {
            return;
        };
        let report = &received.message;
        let written = report.bytes();
        assert!(
            written.len() <= Reports::LONGEST,
            "a report written longer than a message"
        );
        assert_eq!(
            Reports::read(&written).ok().as_ref(),
            Some(report),
            "a report written again reads as another"
        );
    });
}

/// The rest as one order the service hands its helper, on the one channel.
fn request(rest: &[u8]) {
    framed::<Orders>(rest, &[], |read| {
        if let Ok(received) = read {
            assert_eq!(
                received.message.bytes(),
                rest,
                "an order written again differs"
            );
        }
    });
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 4 {
        0 => journal(rest),
        1 => call(rest),
        2 => report(rest),
        _ => request(rest),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
