// SPDX-License-Identifier: Apache-2.0

//! A 7z archive, as the Archive Manager reads one (§7: every parser
//! boundary): the signature header and the next header read and held to
//! their CRC-32s, a packed header decoded through its folder, every folder
//! checked -- its coders a tree, their properties, their memory -- then
//! every entry's data decoded through its folder's coders, each folder
//! once, and again entry by entry, each folder from its start. The reader
//! answers or refuses, never panics, and stops: an entry's data is its
//! stated size, and decoded either way it is the same bytes.
//!
//! Each input is read twice: as it is, which fuzzes the checks of the two
//! CRC-32s that guard every header, and sealed again -- the signature
//! header's fields made 7-Zip's and both CRC-32s taken anew over what the
//! input holds -- which reaches the headers behind them. A packed header's
//! CRC-32 and an entry's are checked where the header states one, after
//! the decoding they guard, which a mutation reaches either way, and a
//! mutated header leaves unstated. The sealing is this harness's, never
//! the product's: an archive is read only as 7-Zip sealed it.
//!
//! Checksums: the CRC-32 of the start header and of the next header,
//! recomputed by `sealed`.

use std::io::Cursor;

use atomos_archive_read::limits::Limits;
use atomos_archive_read::sevenz::{self, Error};

/// The bytes of the signature header: the signature, the version, the
/// start header's CRC-32 and the start header it is taken over -- the next
/// header's offset past these bytes, its size and its CRC-32 (7-Zip's
/// 7zFormat.txt, "SignatureHeader").
const SIGNATURE_HEADER: usize = 32;

/// One run: the bytes as they are, and sealed again.
fn exercise(data: &[u8]) {
    read(data);
    read(&sealed(data));
}

/// `data` as a 7z archive, noughts past its end up to a whole signature
/// header, with 7-Zip's signature and version 0.4 and the CRC-32s that
/// header carries taken anew: the next header's over the bytes its offset
/// and size name, where they lie within the input, then the start header's
/// over its 20 bytes.
fn sealed(data: &[u8]) -> Vec<u8> {
    let mut sealed = data.to_vec();
    if sealed.len() < SIGNATURE_HEADER {
        sealed.resize(SIGNATURE_HEADER, 0);
    }
    sealed[..6].copy_from_slice(&sevenz::SIGNATURE);
    sealed[6..8].copy_from_slice(&[0, 4]);
    let number = |at: usize| {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&sealed[at..at + 8]);
        usize::try_from(u64::from_le_bytes(bytes)).ok()
    };
    let next = number(12)
        .and_then(|offset| SIGNATURE_HEADER.checked_add(offset))
        .zip(number(20))
        .and_then(|(start, size)| Some(start..start.checked_add(size)?))
        .and_then(|bytes| sealed.get(bytes))
        .map(|header| atomos_checksum::IEEE.checksum(header));
    if let Some(next) = next {
        sealed[28..32].copy_from_slice(&next.to_le_bytes());
    }
    let start = atomos_checksum::IEEE.checksum(&sealed[12..32]);
    sealed[8..12].copy_from_slice(&start.to_le_bytes());
    sealed
}

/// Every reading of `data` as a 7z archive: listed, extracted whole, and
/// extracted entry by entry.
fn read(data: &[u8]) {
    // A folder's memory and an entry's data bounded, so that a run stays a
    // run: a bomb the ratio lets through is a test's, not the fuzzer's.
    let limits = Limits {
        entry_bytes: 1 << 20,
        expanded_bytes: 1 << 22,
        ratio: u64::MAX,
        memory: 16 << 20,
        ..Limits::default()
    };
    let Ok(archive) = sevenz::read(&mut Cursor::new(data), &limits) else {
        return;
    };
    let count = archive.entries().len();
    let all: Vec<usize> = (0..count).collect();
    let mut once = vec![None; count];
    let whole: Result<(), Error> = archive.extract(&mut Cursor::new(data), &all, |number, entry| {
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        assert_eq!(
            bytes.len() as u64,
            archive.entries()[number].size,
            "the data is its stated size"
        );
        once[number] = Some(bytes);
        Ok(())
    });
    for (number, expected) in once.iter().enumerate() {
        let Some(expected) = expected else {
            continue;
        };
        let mut again = Vec::new();
        let read: Result<(), Error> =
            archive.extract(&mut Cursor::new(data), &[number], |_, entry| {
                entry.read_to_end(&mut again)?;
                Ok(())
            });
        // An entry's folder is probed past its last entry asked for, after
        // the visit: a folder that fails there fails its last entry read
        // whole and alone alike. Where the whole extraction held, each
        // entry holds alone.
        assert!(read.is_ok() || whole.is_err(), "decoded once, decoded alone");
        if read.is_ok() {
            assert_eq!(&again, expected, "the same bytes alone");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
