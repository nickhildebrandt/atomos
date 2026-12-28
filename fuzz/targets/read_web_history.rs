// SPDX-License-Identifier: Apache-2.0

//! The browser's history (roadmap M22.702), as atomos-web-model reads its
//! append-only log: visits, titles and pages hidden, a last record cut
//! short told apart from every other fault. The log is the person's own
//! state, which any program of theirs may write: any bytes are read as a
//! history or refused whole, never a panic, and the index read, written as
//! a fresh log, reads back as itself and whole. Each input is read twice:
//! as it is, which fuzzes each record's CRC-32C check, and with each
//! record's CRC-32C taken anew over its payload, which reaches the CBOR
//! behind it.
//!
//! Checksums: the CRC-32C of each record's payload (`atomos-append`),
//! recomputed by `sealed`.

use atomos_append::{FRAME, RECORD};
use atomos_web_model::history::{read, written};

/// The log's first line, which the records follow.
const NAME: &[u8] = b"atomos-web-history\n";

/// `bytes` with each record's CRC-32C taken anew over its payload, as
/// `atomos_append::framed` writes it: after the log's first line, record
/// after record, each frame's length read and its checksum written, up to
/// the first record longer than `RECORD` or than the bytes left. Bytes
/// that do not begin with the first line are left as they are.
fn sealed(bytes: &[u8]) -> Vec<u8> {
    let mut sealed = bytes.to_vec();
    if !bytes.starts_with(NAME) {
        return sealed;
    }
    let mut at = NAME.len();
    while let Some(length) = sealed
        .get(at..at + 4)
        .and_then(|length| <[u8; 4]>::try_from(length).ok())
        .and_then(|length| usize::try_from(u32::from_le_bytes(length)).ok())
    {
        if length > RECORD {
            break;
        }
        let payload_at = at + FRAME;
        let Some(end) = payload_at
            .checked_add(length)
            .filter(|&end| end <= sealed.len())
        else {
            break;
        };
        let checksum = atomos_checksum::CASTAGNOLI.checksum(&sealed[payload_at..end]);
        sealed[at + 4..payload_at].copy_from_slice(&checksum.to_le_bytes());
        at = end;
    }
    sealed
}

/// The bytes as the log, held to itself.
fn history(data: &[u8]) {
    let Ok(log) = read(data) else {
        return;
    };
    let again = read(&written(&log.index).expect("an index read is written"))
        .expect("a log written whole");
    assert_eq!(again.index, log.index);
    assert_eq!(again.torn, None);
}

/// One run: the bytes as the log, as they are and sealed.
fn exercise(data: &[u8]) {
    history(data);
    history(&sealed(data));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
