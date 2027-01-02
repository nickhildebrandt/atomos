// SPDX-License-Identifier: Apache-2.0

//! `capture journal`: one whole boot's journal -- the decemberplan's #21,
//! for the private archive alone: every entry journald kept of this boot,
//! in both places it keeps them, read by the journal's one reader of its
//! format ([`crate::journal_reader`], the shipper's `atomos_node::journal`)
//! and written in journald's export format, as `journalctl --output=export`
//! writes it (systemd's `JOURNAL_EXPORT_FORMATS.md`), which
//! `systemd-journal-remote` takes in again.
//!
//! Each entry is written as journalctl 257 writes it, its cursor left out,
//! by the format's one writer ([`atomos_journal_export::as_exported`]),
//! and its journal's sequence id (`__SEQNUM_ID`) written as noughts:
//! journald carries that random id from file to file across boots, and it
//! would tell the machine's journal apart.
//!
//! A journal holds the machine's identifiers by its nature -- the host
//! name in every line a program says it in, the people's names, the
//! machine's and the boot's id, a disk's partition UUID in the names of
//! systemd's units, a neighbour's address in the network's lines -- so the
//! export is kept with every identifier the check knows written over
//! ([`Check::scrubbed`]), each place's length kept, so that a binary
//! field's length still says how long it is; the record counts what was
//! taken, by kind. What of the journal could not be read -- a file
//! journald broke, a field compressed as no library here unpacks -- is
//! said, and the rest is kept, as the journal's reader judges it for every
//! claim that reads the journal: a capture is a record of what there was.

use atomos_journal_export::{Exported, Field, as_exported};
use atomos_node::journal::file::Entry;

use super::Captured;
use super::archive::Archive;
use super::privacy::{Check, places_said};
use crate::journal_reader::{BATCH, BATCHES, Held, Journals};
use crate::machine::Machine;

/// The archive's member the export is kept in.
pub const MEMBER: &str = "journal/boot.export";

/// The most bytes the export is kept to: whole entries up to it, the first
/// always. The privacy check reads the member once for each pattern it
/// knows -- some 800 on the test laptop (laptopcapture2b's run, 786) --
/// and once more after its scrub, so that 64 MiB is some 100 GB searched,
/// a minute or two at `memchr`'s rate, and the scrub holds three copies of
/// it in memory. One entry alone is far below it: the format's reader
/// reads an entry's fields to
/// [`atomos_node::journal::file::ENTRY_LARGEST`] bytes at most.
pub const MOST_BYTES: usize = 64 * 1024 * 1024;

/// This boot's journal captured, every identifier `check` knows written
/// over.
#[must_use]
pub fn captured(machine: &Machine, check: &Check) -> Captured {
    match Journals::of(machine) {
        Ok(mut journals) => kept(
            &journals.read(&|_| true, (BATCH, BATCHES)),
            check,
            MOST_BYTES,
        ),
        Err(error) => Captured {
            unmet: Some(format!(
                "the boot's journal was not read: {}",
                atomos_error::said(&error)
            )),
            ..Captured::default()
        },
    }
}

/// `entry` as `journalctl --output=export` of systemd 257 writes it, its
/// cursor left out, since a cursor names the file it was read from: its
/// time, its time since the boot, its sequence number, its sequence's id
/// and its boot from its header, then its fields in its order -- the
/// `_BOOT_ID` it stores among them left out, as journalctl leaves it out,
/// said once already. Its sequence's id is written as noughts, as the
/// check writes an identifier's text over: a random id journald carries
/// from each of its files to the next, boot after boot, so that it tells
/// the machine's journal apart from every other's.
fn exported(entry: &Entry) -> Vec<u8> {
    let header = [
        ("__REALTIME_TIMESTAMP", entry.realtime.to_string()),
        ("__MONOTONIC_TIMESTAMP", entry.monotonic.to_string()),
        ("__SEQNUM", entry.seqnum.to_string()),
        ("__SEQNUM_ID", "0".repeat(2 * entry.sequence.len())),
        ("_BOOT_ID", atomos_hexadecimal::encode(entry.boot_id)),
    ];
    let header = header
        .iter()
        .map(|(name, value)| Field::new(name.as_bytes(), value.as_bytes()));
    let said = entry
        .fields
        .iter()
        .filter(|(name, _)| name != "_BOOT_ID")
        .map(|(name, value)| Field::new(name.as_bytes(), value));
    as_exported(&Exported {
        fields: header.chain(said).collect(),
    })
}

/// What `held` of this boot's journal gives: its entries exported, up to
/// `most` bytes in whole entries, every identifier `check` knows written
/// over, and what could not be read said.
fn kept(held: &Held, check: &Check, most: usize) -> Captured {
    if held.entries.is_empty() {
        return Captured {
            evidence: unread_said(held),
            unmet: Some("the journal holds no entry of this boot".to_owned()),
            ..Captured::default()
        };
    }
    let mut export = Vec::new();
    let mut written = 0;
    for entry in &held.entries {
        let exported = exported(entry);
        if written > 0 && export.len() + exported.len() > most {
            break;
        }
        export.extend(exported);
        written += 1;
    }
    let stamps = held.entries[..written].iter().map(|entry| entry.monotonic);
    let (first, last) = (
        stamps.clone().min().unwrap_or_default(),
        stamps.max().unwrap_or_default(),
    );
    let (scrubbed, taken) = check.scrubbed(&export);
    let mut evidence = vec![
        format!(
            "{written} entries of this boot, {} bytes in journald's export format, their monotonic stamps from {first} to {last} microseconds",
            export.len()
        ),
        places_said(&taken).map_or_else(
            || "the journal held no identifier of the machine".to_owned(),
            |places| format!("the journal: {places}"),
        ),
    ];
    let left = held.entries.len() - written;
    if left > 0 {
        evidence.push(format!(
            "{left} entries after the first {written} were left out: the export is kept to {most} bytes"
        ));
    }
    let unread_fields: Vec<&String> = held.entries[..written]
        .iter()
        .flat_map(|entry| &entry.unread)
        .collect();
    if let Some(reason) = unread_fields.first() {
        let entries = held.entries[..written]
            .iter()
            .filter(|entry| !entry.unread.is_empty())
            .count();
        evidence.push(format!(
            "{} fields of {entries} entries could not be read and are left out of them, the first: {reason}",
            unread_fields.len()
        ));
    }
    evidence.extend(unread_said(held));
    let mut archive = Archive::default();
    archive.put(MEMBER, scrubbed);
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

/// What of the journal's directories and files could not be read, a
/// sentence each.
fn unread_said(held: &Held) -> Vec<String> {
    held.unread
        .iter()
        .map(|unread| format!("of the journal, not read: {unread}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal_export::entries;
    use atomos_node::journal::file::{Entry, File};

    use super::{MEMBER, MOST_BYTES, captured, exported, kept};
    use crate::capture::privacy::{Check, Identifier, Kind, Value};
    use crate::journal_reader::{BOOT_ID, Held, JOURNALS, MACHINE_ID};
    use crate::machine::Machine;

    /// The machine's identity, which names its journal's directories.
    const MACHINE: &str = "0fec05e2f2524efb82411d5b5587b4a5";

    /// The machine's host name, a word of none of the harness's.
    const HOST: &str = "kq7zvx";

    /// An entry of the boot `[0xab; 16]` at `monotonic`, its message
    /// `message`.
    fn entry(monotonic: u64, message: &str) -> Entry {
        Entry {
            sequence: [0x11; 16],
            seqnum: 7,
            realtime: 1_767_000_000_000_000 + monotonic,
            monotonic,
            boot_id: [0xab; 16],
            fields: vec![
                ("_BOOT_ID".to_owned(), "ab".repeat(16).into_bytes()),
                ("MESSAGE".to_owned(), message.as_bytes().to_vec()),
            ],
            unread: Vec::new(),
        }
    }

    /// The header journalctl writes before an entry's fields, of an entry
    /// made by [`entry`] at `monotonic`: its sequence's id, `11` sixteen
    /// times, written over with noughts.
    fn header(monotonic: u64) -> Vec<u8> {
        format!(
            "__REALTIME_TIMESTAMP={}\n__MONOTONIC_TIMESTAMP={monotonic}\n__SEQNUM=7\n__SEQNUM_ID={}\n_BOOT_ID={}\n",
            1_767_000_000_000_000 + monotonic,
            "0".repeat(32),
            "ab".repeat(16)
        )
        .into_bytes()
    }

    /// The host name in an entry's message is written over in the export,
    /// each letter and digit by a nought and its length kept, and counted;
    /// a journal that holds no identifier is said to.
    ///
    /// Verifies: decision 0263 (a source that holds identifiers by its
    /// nature is scrubbed through the check). Technique: error guessing,
    /// an identifier planted. Oracle: the scrub's rule, by hand.
    #[test]
    fn a_host_name_in_a_message_is_written_over_and_counted() {
        let held = Held {
            entries: vec![
                entry(1_000, &format!("{HOST} started")),
                entry(2_000, "nothing of the machine"),
            ],
            unread: Vec::new(),
        };
        let check = Check::of(&[
            Identifier::new(Kind::HostName, Value::Text(HOST.to_owned())).expect("an identifier"),
        ])
        .expect("searchable");
        let captured = kept(&held, &check, MOST_BYTES);
        assert_eq!(captured.unmet, None);
        let mut wanted = header(1_000);
        wanted.extend(b"MESSAGE=000000 started\n\n");
        wanted.extend(header(2_000));
        wanted.extend(b"MESSAGE=nothing of the machine\n\n");
        let members: Vec<(&str, &[u8])> = captured.archive.members().collect();
        assert_eq!(members, [(MEMBER, wanted.as_slice())]);
        assert_eq!(
            captured.evidence,
            [
                format!(
                    "2 entries of this boot, {} bytes in journald's export format, their monotonic stamps from 1000 to 2000 microseconds",
                    wanted.len()
                ),
                "the journal: written over where the check found an identifier of the machine, in 1 place: host name in 1 place".to_owned(),
            ]
        );
        let clean = kept(&held, &Check::of(&[]).expect("searchable"), MOST_BYTES);
        assert_eq!(
            clean.evidence[1],
            "the journal held no identifier of the machine"
        );
    }

    /// The export is kept to its bound in whole entries, the first always,
    /// and the entries left out are counted; fields and files that could
    /// not be read are said, the rest kept.
    ///
    /// Verifies: decision 0263 (tier 4's journal, its bound). Technique:
    /// boundary values. Oracle: the entries' lengths, by hand.
    #[test]
    fn the_export_is_kept_to_its_bound_in_whole_entries_and_what_was_unread_is_said() {
        let mut broken = entry(1_000, "first");
        broken.unread = vec![
            "MESSAGE_ID: compressed with LZ4".to_owned(),
            "CODE_FILE: not NAME=value".to_owned(),
        ];
        let held = Held {
            entries: vec![broken, entry(2_000, "second"), entry(3_000, "third")],
            unread: vec!["the journal's directory /run/log/journal/x went away".to_owned()],
        };
        let check = Check::of(&[]).expect("searchable");
        let first = exported(&held.entries[0]).len();
        let second = exported(&held.entries[1]).len();
        // Room for the first two, and one byte short of the third.
        let captured = kept(&held, &check, first + second);
        let member = captured
            .archive
            .members()
            .map(|(_, bytes)| bytes.to_vec())
            .next()
            .expect("the export");
        assert_eq!(entries(&member).len(), 2);
        assert_eq!(
            captured.evidence,
            [
                format!(
                    "2 entries of this boot, {} bytes in journald's export format, their monotonic stamps from 1000 to 2000 microseconds",
                    first + second
                ),
                "the journal held no identifier of the machine".to_owned(),
                format!(
                    "1 entries after the first 2 were left out: the export is kept to {} bytes",
                    first + second
                ),
                "2 fields of 1 entries could not be read and are left out of them, the first: MESSAGE_ID: compressed with LZ4".to_owned(),
                "of the journal, not read: the journal's directory /run/log/journal/x went away".to_owned(),
            ]
        );
        // An entry longer than the bound alone is kept all the same.
        let one = kept(&held, &check, 1);
        assert_eq!(one.evidence[0].split(' ').next(), Some("1"));
        assert_eq!(
            one.evidence[2],
            "2 entries after the first 1 were left out: the export is kept to 1 bytes"
        );
    }

    /// The machine under `root` in the boot `boot`, its storage's journal
    /// directory holding `journal` as journald's system file where one is
    /// given.
    fn laid_out(root: &Path, boot: &str, journal: Option<&[u8]>) -> Machine {
        let machine = Machine::under(root);
        let random = machine.path(BOOT_ID);
        std::fs::create_dir_all(random.parent().expect("a directory")).expect("made");
        std::fs::write(random, format!("{boot}\n")).expect("written");
        std::fs::create_dir_all(machine.path("/etc")).expect("made");
        std::fs::write(machine.path(MACHINE_ID), format!("{MACHINE}\n")).expect("written");
        if let Some(bytes) = journal {
            let directory = machine.path(&format!("{}/{MACHINE}", JOURNALS[0]));
            std::fs::create_dir_all(&directory).expect("made");
            std::fs::write(directory.join("system.journal"), bytes).expect("written");
        }
        machine
    }

    /// A boot's id as the kernel writes it.
    fn boot_text(boot: [u8; 16]) -> String {
        let hex = atomos_hexadecimal::encode(boot);
        format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
    }

    /// journald's own file captured: every entry of the machine's boot, in
    /// the order journald received them, each by its stamp as the file
    /// holds it, and the boot's id written over wherever the export says
    /// it; a boot the file holds no entry of is unmet, and so is a machine
    /// that keeps no journal.
    ///
    /// Verifies: decision 0263 (tier 4's journal). Technique: equivalence
    /// classes of a machine's journal. Oracle: journald's own file, read
    /// entry by entry by the format's one reader.
    #[test]
    fn a_boot_s_entries_are_captured_from_journald_s_file_and_another_boot_s_are_not() {
        let written = atomos_testkit::journal_files::UNSEALED;
        let mut file = File::open(written).expect("a journal file");
        let boot = file.entry(0).expect("an entry").boot_id;
        let mut wanted: Vec<(u64, u64)> = (0..file.entries())
            .map(|index| file.entry(index).expect("an entry"))
            .filter(|entry| entry.boot_id == boot)
            .map(|entry| (entry.realtime, entry.monotonic))
            .collect();
        wanted.sort_unstable();
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &boot_text(boot), Some(written));
        let check =
            Check::of(&[Identifier::new(Kind::BootId, Value::Uuid(boot)).expect("an identifier")])
                .expect("searchable");
        let captured = captured(&machine, &check);
        assert_eq!(captured.unmet, None, "{:?}", captured.evidence);
        let member = captured
            .archive
            .members()
            .find(|(name, _)| *name == MEMBER)
            .map(|(_, bytes)| bytes.to_vec())
            .expect("the export");
        assert_eq!(check.found(&member), None);
        let read = entries(&member);
        let stamps: Vec<u64> = read
            .iter()
            .map(|entry| {
                entry
                    .text("__MONOTONIC_TIMESTAMP")
                    .expect("digits")
                    .parse()
                    .expect("a number")
            })
            .collect();
        assert_eq!(
            stamps,
            wanted
                .iter()
                .map(|(_, monotonic)| *monotonic)
                .collect::<Vec<_>>()
        );
        for entry in &read {
            assert_eq!(entry.text("_BOOT_ID"), Some("0".repeat(32).as_str()));
            assert_eq!(entry.text("__SEQNUM_ID"), Some("0".repeat(32).as_str()));
        }
        assert!(
            captured.evidence[1].starts_with(
                "the journal: written over where the check found an identifier of the machine"
            ) && captured.evidence[1].contains("boot id in"),
            "{:?}",
            captured.evidence
        );
        // Another boot: the file holds none of its entries.
        let other = tempfile::tempdir().expect("a directory");
        let machine = laid_out(other.path(), &boot_text([0x5a; 16]), Some(written));
        assert_eq!(
            captured_unmet(&machine),
            "the journal holds no entry of this boot"
        );
        // No journal at all.
        let bare = tempfile::tempdir().expect("a directory");
        let machine = laid_out(bare.path(), &boot_text(boot), None);
        assert_eq!(
            captured_unmet(&machine),
            "the boot's journal was not read: the machine keeps no journal in /var/log/journal or /run/log/journal"
        );
    }

    /// Why `machine`'s journal was not captured: it must not have been.
    fn captured_unmet(machine: &Machine) -> String {
        let captured = captured(machine, &Check::of(&[]).expect("searchable"));
        assert!(captured.archive.is_empty());
        captured.unmet.expect("unmet")
    }
}
