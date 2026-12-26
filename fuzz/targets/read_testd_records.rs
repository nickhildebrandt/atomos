// SPDX-License-Identifier: Apache-2.0

//! The test daemon's records (docs/boot/testd.md, "Said on its line"), read
//! as `atomos test` and the test kit read QEMU's log of the daemon's port
//! (§7: every parser boundary): any octets give their whole records in
//! order, what is no record said with where it is, and a pending end, never
//! a panic; every line read, written again as a record, is read back as
//! itself; and what it says is no record lies within the octets read, in
//! order.
//!
//! Each reading is made twice: of the octets as they are, which fuzzes the
//! checksum's own check, and of the octets sealed again -- each record's
//! checksum taken anew over the payload its length says -- which reaches
//! what lies behind it: a payload that is no text, and the records after
//! one. The sealing is this harness's, never the product's: a record is
//! read only as the daemon wrote it.
//!
//! Checksums: the CRC-32 (IEEE 802.3) of each record's payload, recomputed
//! by `sealed`.

use atomos_test_world::record;

/// The digits of a record's checksum, as `record::encoded` writes it.
const CHECKSUM_DIGITS: usize = 8;

/// One run: the octets as they are and sealed again, each read as records.
fn exercise(data: &[u8]) {
    read_as(data);
    read_as(&sealed(data));
}

/// `data` with each record's checksum taken anew: at a separator followed
/// by a length's digits, a space, eight octets and a space, the eight
/// octets the CRC-32 of the payload the length says, in lower-case
/// hexadecimal as `record::encoded` writes it, where that payload lies
/// within `data`. The next record is looked for after a sealed record's
/// payload, and after the separator where none was sealed.
fn sealed(data: &[u8]) -> Vec<u8> {
    let mut sealed = data.to_vec();
    let mut from = 0;
    while let Some(offset) = sealed
        .get(from..)
        .and_then(|rest| rest.iter().position(|&octet| octet == record::SEPARATOR))
    {
        let length_at = from + offset + 1;
        from = length_at;
        let digits = sealed
            .get(length_at..)
            .unwrap_or_default()
            .iter()
            .take_while(|octet| octet.is_ascii_digit())
            .count();
        let Some(length) = sealed
            .get(length_at..length_at + digits)
            .and_then(|text| std::str::from_utf8(text).ok())
            .and_then(|text| text.parse::<usize>().ok())
        else {
            continue;
        };
        let checksum_at = length_at + digits + 1;
        let payload_at = checksum_at + CHECKSUM_DIGITS + 1;
        let Some(end) = payload_at
            .checked_add(length)
            .filter(|&end| end <= sealed.len())
        else {
            continue;
        };
        if sealed.get(checksum_at - 1) != Some(&b' ') || sealed.get(payload_at - 1) != Some(&b' ') {
            continue;
        }
        let checksum = format!(
            "{:08x}",
            atomos_crc::IEEE.checksum(&sealed[payload_at..end])
        );
        sealed[checksum_at..payload_at - 1].copy_from_slice(checksum.as_bytes());
        from = end;
    }
    sealed
}

/// The octets read as records, each line written back and read again as
/// itself, and the reading checked against the octets it read.
fn read_as(data: &[u8]) {
    let reading = record::read(data);
    assert!(reading.pending <= data.len());
    let mut last = 0;
    for damaged in &reading.damaged {
        assert!(damaged.at >= last && damaged.at < damaged.to && damaged.to <= data.len());
        last = damaged.to;
    }
    let written: Vec<u8> = reading
        .lines
        .iter()
        .flat_map(|line| record::encoded(line).expect("a line read is short enough to write"))
        .collect();
    let again = record::read(&written);
    assert_eq!(again.lines, reading.lines);
    assert!(again.damaged.is_empty() && again.pending == 0);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
