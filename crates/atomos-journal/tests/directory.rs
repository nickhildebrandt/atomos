// SPDX-License-Identifier: Apache-2.0

//! The reader of journald's files held to journalctl's, the oracle:
//! journals the image's journald writes here -- Debian's, pinned and laid
//! over the machine's (decision 0077), run as root of a user namespace
//! with `/run`, `/etc/systemd` and `/var/log` its own -- compact and with
//! offsets of 64 bits, fields compressed with Zstandard, XZ and LZ4, a
//! file put away and the one it wrote last, and the fixtures journald
//! sealed before its sealing was switched off. Every entry
//! `File::entry` reads is held to `journalctl --file -o export` field for
//! field, and the order `Directory::after` ships a directory's entries in,
//! and `Walk` walks them in either way, to `journalctl --directory`'s.
//! journalctl is never run by the product; this test asks it.

use std::path::{Path, PathBuf};

use atomos_journal::directory::Directory;
use atomos_journal::directory::cursor::Cursor;
use atomos_journal::directory::file::Entry;
use atomos_journal::directory::file::File;
use atomos_journal::directory::walk::{Direction, Place, Walk};
use atomos_journal::file::{COMPRESSIONS, Header, Kind, padded};
use atomos_journal_export::Exported;
use atomos_testkit::journal_files;
use atomos_testkit::timeout::Timeout;

/// How journald is asked to write a journal.
struct Asked {
    /// Offsets in entries and arrays of 32 bits, as systemd writes them
    /// since 252.
    compact: bool,
    /// The compression journald uses (`SYSTEMD_JOURNAL_COMPRESS`), as
    /// [`COMPRESSIONS`] names it.
    compression: &'static str,
}

/// How many data objects of the file at `path` are compressed with
/// `compression`, as [`COMPRESSIONS`] names it, every object walked from the
/// header to the tail -- and that its header says it may hold them.
fn compressed(path: &Path, compression: &str) -> usize {
    let bytes = std::fs::read(path).expect("read");
    let header = Header::read(&bytes, bytes.len() as u64).expect("a header");
    let (flag, needed, _) = COMPRESSIONS
        .into_iter()
        .find(|(_, _, name)| *name == compression)
        .expect("a compression");
    assert_ne!(header.incompatible() & needed, 0, "{}", path.display());
    let mut count = 0;
    let mut offset = header.header_size();
    while offset <= header.tail_object_offset() {
        let at = usize::try_from(offset).expect("an offset");
        let object = header
            .object(offset, &bytes[at..], None)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
        count += usize::from(object.kind() == Kind::Data && object.flags() == flag);
        offset += padded(object.size());
    }
    count
}

/// The journal in `directory` walked from its head in `theirs`,
/// journalctl's order -- each entry by its sequence, in hexadecimal, and
/// its number -- and from its tail in that order reversed.
fn walked_in_order(directory: &Path, theirs: &[(Vec<u8>, u64)]) {
    for (place, direction) in [
        (Place::Head, Direction::Forward),
        (Place::Tail, Direction::Backward),
    ] {
        let mut walked: Vec<(Vec<u8>, u64)> = Walk::of(directory, place, direction)
            .expect("listed")
            .map(|walked| {
                let entry = walked.expect("walked").entry;
                (
                    atomos_hexadecimal::encode(entry.sequence).into_bytes(),
                    entry.seqnum,
                )
            })
            .collect();
        if direction == Direction::Backward {
            walked.reverse();
        }
        assert_eq!(walked, theirs, "{} {direction:?}", directory.display());
    }
}

/// A journal journald wrote in `directory` as `asked` says: its files, the
/// one put away first.
fn written(directory: &Path, asked: &Asked) -> Vec<PathBuf> {
    let journal = directory.join("journal");
    std::fs::create_dir_all(&journal).expect("a directory");
    // A line long enough that journald compresses it (above 512 bytes), a
    // short one, a file put away half-way, and an entry of fields of its
    // own through the native protocol -- one empty, one long. The image's
    // programs laid over the machine's first: journald, systemd-cat,
    // journalctl and logger are each the environment's, found where an
    // image has them rather than first on the test's own PATH.
    let script = format!(
        "set -e; PATH=/usr/sbin:/usr/bin:/sbin:/bin; journal=\"$1\"; {}; \
         mount -t tmpfs atomos /run; mount -t tmpfs atomos /etc/systemd; \
         mount -t tmpfs atomos /var/log; mkdir /var/log/journal; \
         mount --bind \"$journal\" /var/log/journal; \
         directory=/var/log/journal/$(cat /etc/machine-id); mkdir -p \"$directory\"; \
         mkdir /etc/systemd/journald.conf.d; \
         printf '[Journal]\\nStorage=persistent\\nSeal=no\\nSystemMaxFileSize=512K\\n' \
           > /etc/systemd/journald.conf.d/atomos.conf; \
         mkdir -p /run/systemd/journal; : > /run/systemd/journal/flushed; \
         /usr/lib/systemd/systemd-journald & journald=$!; sleep 1; \
         for line in 1 2 3 4 5 6; do \
           printf 'atomos-oracle-line %s %0700d\\n' $line 0 | systemd-cat -t atomos; \
           echo \"atomos-oracle-short $line\" | systemd-cat -t atomos -p warning; \
           if [ $line -eq 3 ]; then journalctl --sync; journalctl --rotate; fi; done; \
         printf 'MESSAGE=atomos-oracle-fields\\nATOMOS_EMPTY=\\nATOMOS_LONG=%0900d\\n' 0 \
           | logger --journald; \
         journalctl --sync; kill $journald; wait $journald || true; \
         mv \"$directory\"/*.journal \"$journal\"/",
        atomos_testkit::oracle::laid_over()
    );
    let out = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args([
            "unshare",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            &script,
            "sh",
        ])
        .arg(&journal)
        .env("LANG", "C")
        .env(
            "SYSTEMD_JOURNAL_COMPACT",
            if asked.compact { "1" } else { "0" },
        )
        .env("SYSTEMD_JOURNAL_COMPRESS", asked.compression)
        .output()
        .expect("unshare runs; the mechanism stage checks that it is installed");
    assert!(
        out.status.success(),
        "journald did not write a journal:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut files: Vec<PathBuf> = std::fs::read_dir(&journal)
        .expect("the journal")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "journal")
        })
        .collect();
    // Put away first; the one journald wrote last -- no `@` in its name --
    // last.
    files.sort_by_key(|path| (!path.to_string_lossy().contains('@'), path.clone()));
    assert_eq!(files.len(), 2, "a file put away and the last: {files:?}");
    files
}

/// What the environment's `journalctl` exports, asked with `selection` --
/// `--file=…` or `--directory=…`: every entry, read by the journal's reader
/// of the export format, its fields in their order -- those journalctl adds
/// (`__*`, and the `_BOOT_ID` it lists with them) among them.
fn exported(selection: &str) -> Vec<Exported> {
    let out = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args(atomos_testkit::oracle::words(journal_files::JOURNALCTL))
        .args([selection, "-o", "export"])
        .envs(journal_files::ENVIRONMENT)
        .output()
        .expect("timeout runs");
    assert!(
        out.status.success(),
        "journalctl {selection} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // journalctl writes every entry whole, each ended by its empty line:
    // every byte of the export a field's or an entry's end.
    let entries = atomos_journal_export::entries(&out.stdout);
    let framed: usize = entries
        .iter()
        .map(|entry| {
            entry
                .fields
                .iter()
                .map(atomos_journal_export::Field::framed_length)
                .sum::<usize>()
                + 1
        })
        .sum();
    assert_eq!(
        framed,
        out.stdout.len(),
        "the export holds whole entries alone"
    );
    entries
}

/// The value of the field `name` journalctl exported.
fn value<'a>(exported: &'a Exported, name: &str) -> &'a [u8] {
    exported
        .value(name)
        .unwrap_or_else(|| panic!("no {name} in {exported:?}"))
}

/// A number journalctl exported.
fn exported_number(exported: &Exported, name: &str) -> u64 {
    std::str::from_utf8(value(exported, name))
        .expect("digits")
        .parse()
        .expect("a number")
}

/// Whether `read`, the entry `File::entry` read, is what journalctl
/// exported of it, field for field -- an LZ4-compressed field, which the
/// reader does not unpack, said among its unread instead -- and how many
/// fields were compressed so.
fn compared(read: &Entry, exported: &Exported, place: &str) -> usize {
    assert_eq!(
        read.seqnum,
        exported_number(exported, "__SEQNUM"),
        "{place}"
    );
    assert_eq!(
        read.realtime,
        exported_number(exported, "__REALTIME_TIMESTAMP"),
        "{place}"
    );
    assert_eq!(
        read.monotonic,
        exported_number(exported, "__MONOTONIC_TIMESTAMP"),
        "{place}"
    );
    assert_eq!(
        atomos_hexadecimal::encode(read.sequence).as_bytes(),
        value(exported, "__SEQNUM_ID"),
        "{place}"
    );
    let boot = atomos_hexadecimal::encode(read.boot_id);
    assert_eq!(boot.as_bytes(), value(exported, "_BOOT_ID"), "{place}");
    // journalctl lists the entry's `_BOOT_ID` with its own fields, from the
    // entry's header, and leaves the field out where the entry holds it.
    let theirs: Vec<(String, Vec<u8>)> = exported
        .fields
        .iter()
        .filter(|field| !field.name.starts_with(b"__"))
        .skip(1)
        .map(|field| {
            (
                String::from_utf8(field.name.clone()).expect("a name"),
                field.value.clone(),
            )
        })
        .collect();
    let ours: Vec<&(String, Vec<u8>)> = read
        .fields
        .iter()
        .filter(|(name, value)| name != "_BOOT_ID" || *value != boot.as_bytes())
        .collect();
    let mut left = ours.into_iter().peekable();
    let mut lz4 = 0;
    for field in &theirs {
        if left.peek() == Some(&field) {
            left.next();
        } else {
            // Compressed as nothing here unpacks: long enough that
            // journald compressed it.
            assert!(
                field.1.len() + field.0.len() + 1 >= 512,
                "{place}: {} is not read",
                field.0
            );
            lz4 += 1;
        }
    }
    assert_eq!(
        left.next(),
        None,
        "{place}: a field journalctl does not list"
    );
    assert_eq!(read.unread.len(), lz4, "{place}: {:?}", read.unread);
    assert!(
        read.unread
            .iter()
            .all(|why| why == "a field compressed with LZ4, which nothing here unpacks"),
        "{place}: {:?}",
        read.unread
    );
    lz4
}

/// Every entry of the file at `path` read and held to journalctl's export
/// of it: how many fields were compressed with LZ4.
fn file_compared(path: &Path) -> usize {
    let theirs = exported(&format!("--file={}", path.display()));
    let mut file = File::open(std::fs::File::open(path).expect("opened"))
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    assert_eq!(file.entries(), theirs.len() as u64, "{}", path.display());
    let mut lz4 = 0;
    for (index, exported) in theirs.iter().enumerate() {
        let read = file.entry(index as u64).unwrap_or_else(|error| {
            panic!(
                "{}, entry {index}: {}",
                path.display(),
                atomos_error::said(&error)
            )
        });
        lz4 += compared(
            &read,
            exported,
            &format!("{}, entry {index}", path.display()),
        );
    }
    lz4
}

#[test]
#[ignore = "an oracle: needs the pinned journalctl, systemd-journald, systemd-cat and logger, unshare and timeout, and the mechanism stage runs it"]
fn every_entry_journald_writes_reads_as_journalctl_exports_it() {
    let scratch = tempfile::Builder::new()
        .prefix("atomos-node-journal-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    for (index, asked) in [
        Asked {
            compact: true,
            compression: "ZSTD",
        },
        Asked {
            compact: false,
            compression: "ZSTD",
        },
        Asked {
            compact: true,
            compression: "XZ",
        },
        Asked {
            compact: false,
            compression: "LZ4",
        },
    ]
    .iter()
    .enumerate()
    {
        let directory = scratch.path().join(index.to_string());
        let files = written(&directory, asked);
        let lz4: usize = files.iter().map(|path| file_compared(path)).sum();
        // Every long line, and the long field, compressed as asked.
        let packed: usize = files
            .iter()
            .map(|path| compressed(path, asked.compression))
            .sum();
        assert_eq!(packed, 7, "journald compressed with {}", asked.compression);
        if asked.compression == "LZ4" {
            assert_eq!(lz4, 7, "journald compressed with LZ4");
        } else {
            assert_eq!(lz4, 0);
        }
        // And the directory shipped in journalctl's order.
        let journal = files[0].parent().expect("its directory");
        let theirs: Vec<(Vec<u8>, u64)> = exported(&format!("--directory={}", journal.display()))
            .iter()
            .map(|entry| {
                (
                    value(entry, "__SEQNUM_ID").to_vec(),
                    exported_number(entry, "__SEQNUM"),
                )
            })
            .collect();
        let mut shipper = Directory::of(journal);
        assert_eq!(shipper.looked_at(), Vec::<String>::new());
        let batch = shipper.after(&Cursor::default(), 10_000, &|_| true);
        let ours: Vec<(Vec<u8>, u64)> = batch
            .entries
            .iter()
            .map(|entry| {
                (
                    atomos_hexadecimal::encode(entry.sequence).into_bytes(),
                    entry.seqnum,
                )
            })
            .collect();
        assert_eq!(ours, theirs, "{}", journal.display());
        walked_in_order(journal, &theirs);
        // Nothing said but each entry with a field nothing here unpacks:
        // LZ4's, read without it.
        let unread = batch
            .entries
            .iter()
            .filter(|entry| !entry.unread.is_empty())
            .count();
        assert_eq!(batch.said.len(), unread, "{:?}", batch.said);
        assert!(
            batch.said.iter().all(|line| line.contains(
                "of its fields not read, the first: a field compressed with LZ4, which nothing \
                 here unpacks; shipped without them"
            )),
            "{:?}",
            batch.said
        );
        assert_eq!(batch.lost, Vec::<(String, u64)>::new());
    }
    // And the files journald sealed for the tests, each a copy.
    for (name, bytes) in [
        ("archived", journal_files::ARCHIVED),
        ("active", journal_files::ACTIVE),
        ("restarted", journal_files::RESTARTED),
        ("wide", journal_files::WIDE),
        ("unsealed", journal_files::UNSEALED),
    ] {
        let path = scratch.path().join(format!("{name}.journal"));
        std::fs::write(&path, bytes).expect("written");
        assert_eq!(file_compared(&path), 0);
    }
}
