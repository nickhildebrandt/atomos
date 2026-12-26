// SPDX-License-Identifier: Apache-2.0

//! What the operations service reads (§7: every parser boundary, decision
//! 0335), the first byte choosing:
//!
//! - `0`: the rest as a piece of work's journal, through
//!   `journal::read`: what reads takes no more than the bytes, is the
//!   very bytes it took when its first line and its records are written
//!   again, and says a state or none (`recovery::state`) -- read as the
//!   bytes are, which fuzzes the CRC-32C's own check, and sealed again,
//!   each record's CRC-32C taken anew over its payload, which reaches the
//!   records' decoding and their order behind it; the sealing is this
//!   harness's, never the service's;
//! - `1`: the rest as a D-Bus message an app sends, its body read as a
//!   `Copy`'s, a `Resume`'s and a `Discard`'s arguments: a work read is
//!   one that may start, hands a descriptor for each of its folders and
//!   at most one proof of each kind, and each call reads as itself when
//!   written as an app writes it, its proofs among them;
//! - `2`: the rest as what a job's helper says on its channel, through
//!   `Report::read`: a report read takes no more than the bytes and reads
//!   as itself when written again;
//! - `3`: the rest as a request the service hands its helper, through
//!   `Request::read`: one read is the very bytes when written again.
//!
//! The journals are the person's own files; the calls come from any app
//! of the person's; the reports from a helper that read files nobody
//! vouches for.
//!
//! Checksums: the CRC-32C of each journal record's payload, recomputed by
//! `sealed`; the calls, the reports and the requests carry none.

use atomos_dbus::message::Message;
use atomos_operations::interface;
use atomos_operations::journal;
use atomos_operations::proof::PROOFS;
use atomos_operations::recovery;
use atomos_operations::running::{Report, Request};
use atomos_operations::work::Kind;

/// The bytes that frame a journal's record: its payload's length and its
/// CRC-32C, each a little-endian 32-bit number.
const FRAME: usize = 8;

/// `rest` with each journal record's CRC-32C taken anew over its payload,
/// as `journal::Record::framed` writes it: after the journal's first line,
/// record after record, each frame's length read and its checksum written,
/// up to the first record longer than `journal::RECORD` or than the bytes
/// left. Bytes that do not begin with the first line are left as they are.
fn sealed(rest: &[u8]) -> Vec<u8> {
    let mut sealed = rest.to_vec();
    let Some(records) = rest
        .strip_prefix(journal::NAME.as_bytes())
        .and_then(|after| after.strip_prefix(b"\n"))
    else {
        return sealed;
    };
    let mut at = rest.len() - records.len();
    while let Some(length) = sealed
        .get(at..at + 4)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .and_then(|bytes| usize::try_from(u32::from_le_bytes(bytes)).ok())
    {
        if length > journal::RECORD {
            break;
        }
        let payload_at = at + FRAME;
        let Some(end) = payload_at
            .checked_add(length)
            .filter(|&end| end <= sealed.len())
        else {
            break;
        };
        let checksum = atomos_crc::CASTAGNOLI.checksum(&sealed[payload_at..end]);
        sealed[at + 4..payload_at].copy_from_slice(&checksum.to_le_bytes());
        at = end;
    }
    sealed
}

/// The rest as a journal.
fn journal(rest: &[u8]) {
    let Ok(read) = journal::read(rest) else {
        return;
    };
    assert!(read.length <= rest.len(), "a journal read past its bytes");
    let (first, others) = read.records.split_first().expect("a journal read begins");
    let mut written = first.beginning().expect("a record read is framed again");
    written.extend(
        others
            .iter()
            .flat_map(|record| record.framed().expect("a record read is framed again")),
    );
    assert_eq!(
        written.as_slice(),
        &rest[..read.length],
        "a journal written again differs"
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

/// The rest as what a helper says.
fn report(rest: &[u8]) {
    let Ok(Some((report, taken))) = Report::read(rest) else {
        return;
    };
    assert!(taken <= rest.len(), "a report read past its bytes");
    let written = report.bytes();
    assert_eq!(
        Report::read(&written).ok(),
        Some(Some((report, written.len()))),
        "a report written again reads as another"
    );
}

/// The rest as a request.
fn request(rest: &[u8]) {
    let Some(bytes) = rest.try_into().ok() else {
        return;
    };
    if let Some(request) = Request::read(&bytes) {
        assert_eq!(request.bytes(), bytes, "a request written again differs");
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 4 {
        0 => {
            journal(rest);
            journal(&sealed(rest));
        }
        1 => call(rest),
        2 => report(rest),
        _ => request(rest),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
