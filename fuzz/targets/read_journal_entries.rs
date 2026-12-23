// SPDX-License-Identifier: Apache-2.0

//! A journal file as the shipper reads it (roadmap M7.5): its header, which
//! it must refuse exactly where the format's `Header::read` does, then
//! every entry it counts -- the chain of entry arrays followed, when each
//! was received, each entry and each of its data objects held to the
//! format's checks, selected by its small fields alike whether it is kept
//! or shipped, fields
//! unpacked where compressed, an entry's fields read to their bound -- what
//! reading it costs never past its object and `ENTRY_LARGEST`, however
//! many items it names. The file is whatever whoever was root on the
//! machine wrote.

use atomos_journal::file::Header;
use atomos_node::journal::file::{ENTRY_LARGEST, File, LARGEST};

/// The most entries of one input read: a file may count any number.
const ENTRIES: u64 = 256;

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
