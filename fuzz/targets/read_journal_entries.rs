// SPDX-License-Identifier: Apache-2.0

//! A journal file as the shipper reads it (roadmap M7.5): its header, which
//! it must refuse exactly where the format's `Header::read` does, then
//! every entry it counts -- the chain of entry arrays followed, when each
//! was received, each entry and each of its data objects held to the
//! format's checks, selected by its small fields alike whether it is kept
//! or shipped, fields
//! unpacked where compressed, an entry's fields read to their bound -- what
//! reading it costs never past its object and `ENTRY_LARGEST`, however
//! many items it names. And as the shared reader looks it up
//! (`atomos_journal::reader`): each entry read whole stamped as the shipper
//! reads it, the entries holding some of its fields found by the file's hash
//! tables, and a field of it read alone. The file is whatever whoever was
//! root on the machine wrote.
//!
//! Checksums: the CRC32s and the integrity check of an xz-compressed data
//! object's stream.

use atomos_journal::file::Header;
use atomos_journal::reader::{LARGEST, Reader};
use atomos_node::journal::file::{ENTRY_LARGEST, Entry, File};

/// The most entries of one input read: a file may count any number.
const ENTRIES: u64 = 256;

/// The most fields of one entry looked up, and of the entries found by
/// each the most stamped.
const LOOKED_UP: usize = 4;

/// Entry `index`, read whole as `entry`, as the shared reader has it: the
/// same object, so the same stamp; the entries holding a few of its fields
/// looked up; and each of those fields read alone, as the entry holds it.
fn looked_up(reader: &mut Reader<&[u8]>, index: u64, entry: &Entry) {
    let offset = reader
        .entry_offset(index)
        .expect("found as the shipper finds it");
    let stamp = reader
        .stamp(offset)
        .expect("stamped as the shipper reads it");
    assert_eq!(
        (
            stamp.sequence,
            stamp.seqnum,
            stamp.realtime,
            stamp.monotonic,
            stamp.boot_id
        ),
        (
            entry.sequence,
            entry.seqnum,
            entry.realtime,
            entry.monotonic,
            entry.boot_id
        ),
        "stamped otherwise than read whole"
    );
    for (name, value) in entry.fields.iter().take(LOOKED_UP) {
        let field = [name.as_bytes(), b"=", value].concat();
        if let Ok(found) = reader.holding(&field) {
            for holding in found.into_iter().take(LOOKED_UP) {
                let _ = reader
                    .stamp(holding)
                    .map_err(|error| atomos_error::said(&error));
            }
        }
        if let Ok(Some(alone)) = reader.field(offset, name) {
            assert!(
                entry
                    .fields
                    .iter()
                    .any(|(held, read)| held == name && *read == alone)
                    || !entry.unread.is_empty(),
                "a field read alone that the entry does not hold"
            );
        }
    }
}

/// One run: the bytes as a journal file journald wrote.
fn exercise(data: &[u8]) {
    let header = Header::read(data, data.len() as u64);
    match File::open(data) {
        Ok(mut file) => {
            assert!(
                header.is_ok(),
                "opened a file whose header the format refuses"
            );
            let _ = (file.id(), file.written(), file.header().state().word());
            let mut reader = Reader::open(data).expect("opened as the shipper opens it");
            for index in 0..file.entries().min(ENTRIES) {
                // When it was received, which orders it among the files' --
                // read from the entry object alone -- had wherever the
                // whole entry is.
                let received = file.received(index);
                match file.entry(index) {
                    Ok(entry) => {
                        assert_eq!(
                            received.ok(),
                            Some((entry.realtime, entry.seqnum)),
                            "an entry read whole whose order was not had"
                        );
                        let _ = (entry.field("MESSAGE"), entry.unread.len());
                        // Selected by its small fields: kept, it holds no
                        // field but those of the entry read whole, in their
                        // order, and costs less; shipped, it is the entry
                        // read whole again.
                        let kept = file.selected(index, &|_| false).expect("read once");
                        assert!(!kept.shipped);
                        let mut among = entry.fields.iter();
                        assert!(
                            kept.entry
                                .fields
                                .iter()
                                .all(|field| among.any(|whole| whole == field)),
                            "a field kept that the entry read whole has not"
                        );
                        let shipped = file.selected(index, &|_| true).expect("read once");
                        assert!(shipped.shipped && kept.cost <= shipped.cost);
                        // Its object, at most LARGEST, and its fields to
                        // their bound: whatever the file says.
                        assert!(
                            shipped.cost <= LARGEST + ENTRY_LARGEST,
                            "an entry read past its bound: {}",
                            shipped.cost
                        );
                        assert!(
                            shipped.entry.size() as u64 <= ENTRY_LARGEST,
                            "an entry holding past its bound: {}",
                            shipped.entry.size()
                        );
                        assert_eq!(shipped.entry, entry, "selected and whole differ");
                        looked_up(&mut reader, index, &entry);
                    }
                    Err(error) => {
                        let _ = atomos_error::said(&error);
                    }
                }
            }
        }
        Err(error) => {
            assert!(
                header.is_err(),
                "refused a file whose header the format reads"
            );
            let _ = atomos_error::said(&error);
        }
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
        eprintln!("read_journal_entries: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
