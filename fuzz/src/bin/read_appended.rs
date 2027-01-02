// SPDX-License-Identifier: Apache-2.0

//! The append form of a program's state (§5d rule 52), as `atomos-append`
//! reads a log any program of a person's may have written: the browser's
//! history, the operations journal, past the line each begins with. Any
//! bytes are read as whole records and where a torn last one begins, or
//! refused, never a panic; the records read, framed again, are exactly
//! the bytes before the torn tail, and a tail is torn only where it is the
//! last record's. The input's first byte chooses: even, the rest read as
//! it is, which fuzzes the CRC-32C's own check; odd, each record's CRC-32C
//! taken anew over its payload first, which reaches the records behind
//! the first the fuzzer's bytes would fail.
//!
//! Checksums: the CRC-32C of each record's payload, recomputed by
//! `sealed`.

use atomos_append::{FRAME, RECORD, framed, read};

/// `bytes` with each record's CRC-32C taken anew over its payload, as
/// `atomos_append::framed` writes it: record after record, each frame's
/// length read and its checksum written, up to the first record longer
/// than `RECORD` or than the bytes left.
fn sealed(bytes: &[u8]) -> Vec<u8> {
    let mut sealed = bytes.to_vec();
    let mut at = 0;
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

/// The bytes read as records, held to themselves.
fn records(bytes: &[u8]) {
    let Ok(read) = read(bytes) else {
        return;
    };
    let end = read.torn.unwrap_or(bytes.len());
    assert!(end <= bytes.len(), "records read past their bytes");
    let again: Vec<u8> = read
        .records
        .iter()
        .flat_map(|record| framed(record.payload).expect("a payload read is framed again"))
        .collect();
    assert_eq!(
        again.as_slice(),
        &bytes[..end],
        "records framed again differ"
    );
    if let Some(torn) = read.torn {
        // Torn is a last record's: its frame or its payload runs past the
        // bytes, or it ends them.
        let tail = &bytes[torn..];
        if let Some(frame) = tail.first_chunk::<4>() {
            let length = usize::try_from(u32::from_le_bytes(*frame)).expect("a length");
            assert!(length <= RECORD, "a torn tail past the bound");
            assert!(
                tail.len() <= FRAME + length,
                "a record torn with bytes behind it"
            );
        }
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let [choice, rest @ ..] = data else {
        return;
    };
    if choice % 2 == 0 {
        records(rest);
    } else {
        records(&sealed(rest));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
