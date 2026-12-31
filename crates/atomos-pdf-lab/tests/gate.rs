// SPDX-License-Identifier: Apache-2.0

//! The corpus gates' reading of the laid corpus over stores of the tests'
//! own (REQ-PDF-247, REQ-PDF-33): a file not laid fails a gate naming the
//! lay, one damaged is refused by its digest and names its place, one of a
//! linked server is only said, a full store is read in a network without a
//! way out, and the file being read is named where an abort leaves it.
//! None needs a network: they run in every stage's L1-L2 tests, where the
//! gates over the corpus itself -- the syntax's and the interpreter's --
//! wait for their suite's stages to lay it.

mod common;

use std::path::Path;

use atomos_corpora::laid::Laid;
use atomos_corpora::store::{Error, LAY, Store};
use atomos_pdf_lab::gate::{Reading, Sorted, Unheld, read_laid};
use atomos_pdf_lab::manifest::{Digest, Manifest, Reach};
use atomos_testkit::network_namespace::isolated;
use atomos_testkit::timeout::Timeout;

use common::directory;

/// A manifest of one source on GitHub, `one`, its tree listed, and of one
/// whose files a `.link` names, `linked`: a file of each, `bytes`.
fn manifest_of(bytes: &[u8]) -> Manifest {
    let row = |path: &str, origin: &str| {
        format!(
            "{path}\t{}\t{}\t{origin}\t-\tparse\n",
            Digest::of(bytes),
            bytes.len()
        )
    };
    Manifest::read(
        "open\tyes\t-\tfree to share\n",
        "one\topen\tv1\thttps://github.com/o/one\ttree .\tparse\tx\n\
         linked\topen\tv1\thttps://github.com/o/one\tlinks .\tparse\tx\n",
        &(row("linked/b.pdf", "https://e.org/b.pdf")
            + &row(
                "one/a.pdf",
                "https://raw.githubusercontent.com/o/one/v1/a.pdf",
            )),
    )
    .expect("the test's manifest reads")
}

/// `bytes` written in the store in `directory` where the file `of` is
/// laid: the file itself, or another in its place.
fn put(directory: &Path, of: &[u8], bytes: &[u8]) {
    let place = Store::at(directory).place(&Digest::of(of).0);
    std::fs::create_dir_all(place.parent().expect("its directory")).expect("made");
    std::fs::write(&place, bytes).expect("written in its place");
}

/// The bytes of a corpus file: any bytes -- what a gate makes of them is
/// the gate's own reading.
const FILE: &[u8] = b"%PDF-1.7 a corpus file";

/// What reading the laid store in `directory` at `reach` came to, and the
/// files handed to the gate's reading.
fn gated(directory: &Path, reach: Reach) -> (Sorted, Vec<String>) {
    let mut handed = Vec::new();
    let sorted = read_laid(
        &manifest_of(FILE),
        &Laid::at(directory),
        reach,
        Reading::said_in(directory, "test gate"),
        |entry, _| handed.push(entry.path.clone()),
    )
    .expect("the file being read named");
    (sorted, handed)
}

/// Verifies: REQ-PDF-247, REQ-PDF-33. Technique: error guessing. Oracle:
/// the gates' definition -- a file the stage did not lay fails the gate,
/// the failure naming the lay that lays it at the gate's reach, where a
/// file of a linked server is only said; and a file in its place that is
/// not the manifest's is refused by its digest, never handed to the gate.
#[test]
fn a_file_not_laid_names_the_lay_and_one_damaged_is_refused_by_its_digest() {
    let directory = directory();
    let (empty, handed) = gated(directory.path(), Reach::Whole);
    assert!(handed.is_empty(), "{handed:?}");
    assert_eq!(
        (empty.chosen, empty.read, empty.unlinked.as_slice()),
        (2, 0, ["linked/b.pdf".to_owned()].as_slice())
    );
    assert_eq!(empty.unlaid.len(), 1, "{:?}", empty.unlaid);
    assert!(
        empty.unlaid[0].starts_with("one/a.pdf is not laid in ")
            && empty.unlaid[0].ends_with(&format!("`{LAY}` lays the corpora there")),
        "{}",
        empty.unlaid[0]
    );
    let unheld = empty.held().expect_err("the gate fails");
    assert!(matches!(unheld, Unheld::Unlaid { .. }), "{unheld:?}");
    assert!(
        unheld.to_string().starts_with(&format!(
            "1 of the 2 files the gate reads are not laid; lay them with `{LAY} --tier release`: \
             one/a.pdf is not laid in "
        )),
        "{}",
        atomos_error::said(&unheld)
    );
    // Stage 2's sample, of the files a source's tree holds: the lay of the
    // sample is named, without a tier.
    let (sample, _) = gated(directory.path(), Reach::Sample);
    assert_eq!((sample.chosen, sample.unlinked.len()), (1, 0));
    assert!(
        sample
            .held()
            .expect_err("the gate fails")
            .to_string()
            .contains(&format!("; lay them with `{LAY}`: one/a.pdf")),
        "{sample:?}"
    );
    let mut changed = FILE.to_vec();
    changed[0] = b'#';
    put(directory.path(), FILE, &changed);
    let (damaged, handed) = gated(directory.path(), Reach::Whole);
    assert!(handed.is_empty(), "{handed:?}");
    assert!(damaged.unlaid.is_empty(), "{:?}", damaged.unlaid);
    assert_eq!(damaged.unread.len(), 2, "{:?}", damaged.unread);
    // A lay passes over a file of its size in its place: the place is
    // named, to remove before the lay lays it again.
    let place = Store::at(directory.path()).place(&Digest::of(FILE).0);
    assert!(
        damaged.unread[1].starts_with(&format!(
            "{} holds {} bytes of SHA-256 {}, where one/a.pdf is pinned at {} bytes of {}; \
             remove it, and `{LAY}` lays it again",
            place.display(),
            FILE.len(),
            Digest::of(&changed),
            FILE.len(),
            Digest::of(FILE)
        )),
        "{}",
        damaged.unread[1]
    );
    let unheld = damaged.held().expect_err("the gate fails");
    assert!(matches!(unheld, Unheld::Unread { .. }), "{unheld:?}");
    assert!(
        unheld.to_string().starts_with(&format!(
            "files laid that cannot be read as the manifest pins them; remove each place named, \
             and `{LAY} --tier release` lays them again: {} holds {} bytes of SHA-256 ",
            place.display(),
            FILE.len()
        )),
        "{}",
        atomos_error::said(&unheld)
    );
}

/// Verifies: REQ-PDF-247. Technique: scenario. Oracle: the gates'
/// definition -- a full store is read offline: in a network of its own,
/// the loopback alone and no route, where any fetch fails at once, every
/// file chosen is handed to the gate's reading as the manifest pins it,
/// named while it is read, and nothing is named once all were read.
#[test]
fn a_full_store_is_read_in_a_network_without_a_way_out() {
    isolated(Timeout::Start, || {
        let directory = directory();
        put(directory.path(), FILE, FILE);
        let reading = Reading::said_in(directory.path(), "test gate");
        let named = reading.path().to_owned();
        assert_eq!(named, directory.path().join("test-gate-reading"));
        let mut handed = Vec::new();
        let sorted = read_laid(
            &manifest_of(FILE),
            &Laid::at(directory.path()),
            Reach::Whole,
            reading,
            |entry, bytes| {
                let being_read = std::fs::read_to_string(&named).expect("named");
                handed.push((entry.path.clone(), being_read, bytes));
            },
        )
        .expect("the file being read named");
        sorted
            .held()
            .expect("every file laid as the manifest pins it");
        assert_eq!(
            (sorted.chosen, sorted.read, sorted.unlinked.len()),
            (2, 2, 0)
        );
        assert_eq!(
            handed,
            [
                (
                    "linked/b.pdf".to_owned(),
                    "linked/b.pdf\n".to_owned(),
                    FILE.to_vec()
                ),
                (
                    "one/a.pdf".to_owned(),
                    "one/a.pdf\n".to_owned(),
                    FILE.to_vec()
                ),
            ]
        );
        assert!(!named.exists());
    });
}

/// Verifies: REQ-PDF-33. Technique: scenario. Oracle: the gates'
/// definition -- before each file is read its path alone is named in a
/// file of its own, which a run that read every file removes, so that a
/// run an abort ended leaves the file it was reading named.
#[test]
fn the_file_being_read_is_named_where_an_abort_leaves_it() {
    let directory = directory();
    let reading = Reading::said_in(directory.path(), "parse-level gate");
    let named = directory.path().join("parse-level-gate-reading");
    assert_eq!(reading.path(), named.as_path());
    reading.now("pdfjs/first.pdf").expect("named");
    reading.now("verapdf/second file.pdf").expect("named");
    // What an abort here would leave: the second file, and only it.
    assert_eq!(
        std::fs::read_to_string(&named).expect("named"),
        "verapdf/second file.pdf\n"
    );
    reading.ended().expect("removed");
    assert!(!named.exists());
    // A run that read no file named none, and ends all the same.
    Reading::said_in(directory.path(), "parse-level gate")
        .ended()
        .expect("nothing to remove");
}

/// Verifies: REQ-PDF-33. Technique: fault injection. Oracle: the gates'
/// definition -- a name of the file being read that cannot be written, or
/// cannot be removed, fails the gate's reading with its place, rather than
/// leaving an abort's file unnamed.
#[test]
fn a_name_that_cannot_be_written_or_removed_is_said_with_its_place() {
    let directory = directory();
    put(directory.path(), FILE, FILE);
    let nowhere = directory.path().join("nowhere");
    let refused = read_laid(
        &manifest_of(FILE),
        &Laid::at(directory.path()),
        Reach::Whole,
        Reading::said_in(&nowhere, "test gate"),
        |entry, _| panic!("{} handed though it could not be named", entry.path),
    )
    .expect_err("not named");
    assert!(
        matches!(&refused, Error::File { doing: "naming the file being read in", path, .. } if path == &nowhere.join("test-gate-reading")),
        "{refused:?}"
    );
    // Something that is no file in its place, which cannot be removed as
    // one: the run's end is refused with it.
    let reading = Reading::said_in(directory.path(), "test gate");
    std::fs::create_dir(reading.path()).expect("a directory in its place");
    std::fs::write(reading.path().join("kept"), b"x").expect("written");
    let place = reading.path().to_owned();
    let refused = reading.ended().expect_err("not removed");
    assert!(
        matches!(&refused, Error::File { doing: "removing the name of the file being read in", path, .. } if path == &place),
        "{refused:?}"
    );
    // A gate whose run ends where that is still in the name's place: its
    // reading, of a store where nothing is laid, is refused at its end.
    let refused = read_laid(
        &manifest_of(FILE),
        &Laid::at(&nowhere),
        Reach::Whole,
        Reading::said_in(directory.path(), "test gate"),
        |entry, _| panic!("{} handed from an empty store", entry.path),
    )
    .expect_err("not ended");
    assert!(
        matches!(
            &refused,
            Error::File {
                doing: "removing the name of the file being read in",
                ..
            }
        ),
        "{refused:?}"
    );
}
