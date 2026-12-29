// SPDX-License-Identifier: Apache-2.0

//! The parse-level gate over stores of the tests' own (REQ-PDF-247,
//! REQ-PDF-33): a file not laid fails it naming the lay, one damaged is
//! refused by its digest and names its place, a full store is read in a
//! network without a way out, and the file being read is named where an
//! abort leaves it. None needs a network: they run in every stage's
//! L1-L2 tests, where the gate over the corpus itself (`corpus`) waits
//! for its suite's stages to lay it.

mod gate;

use std::path::Path;

use atomos_pdf_lab::manifest::{Digest, Manifest, Reach};
use atomos_pdf_lab::store::{LAY, Laid, Store};
use atomos_testkit::network_namespace::isolated;
use atomos_testkit::timeout::Timeout;

use gate::{Reading, gate, held};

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
    let place = Store::at(directory).place(&Digest::of(of));
    std::fs::create_dir_all(place.parent().expect("its directory")).expect("made");
    std::fs::write(&place, bytes).expect("written in its place");
}

/// A file the syntax opens: a catalogue, an empty page tree, its
/// cross-reference table.
const OPENED: &[u8] = b"%PDF-1.7
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [] /Count 0 >>
endobj
xref
0 3
0000000000 65535 f\r
0000000009 00000 n\r
0000000058 00000 n\r
trailer
<< /Size 3 /Root 1 0 R >>
startxref
110
%%EOF
";

/// Verifies: REQ-PDF-247, REQ-PDF-33. Technique: error guessing. Oracle:
/// the gate's definition -- a file the stage did not lay fails the gate, the failure
/// naming the lay that lays it, where a file of a linked server is only
/// said; and a file in its place that is not the manifest's is refused by
/// its digest, never read.
#[test]
fn a_file_not_laid_names_the_lay_and_one_damaged_is_refused_by_its_digest() {
    let manifest = manifest_of(OPENED);
    let directory = atomos_testkit::shallow::directory("parse-gate-laid").expect("a directory");
    let laid = Laid::at(directory.path());
    let empty = gate(&manifest, &laid, Reach::Whole, directory.path());
    assert_eq!(empty.unlinked, ["linked/b.pdf"]);
    assert_eq!(empty.unlaid.len(), 1, "{:?}", empty.unlaid);
    assert!(
        empty.unlaid[0].starts_with("one/a.pdf is not laid in ")
            && empty.unlaid[0].ends_with(&format!("`{LAY}` lays the corpus there")),
        "{}",
        empty.unlaid[0]
    );
    let mut changed = OPENED.to_vec();
    changed[0] = b'#';
    put(directory.path(), OPENED, &changed);
    let damaged = gate(&manifest, &laid, Reach::Whole, directory.path());
    assert!(damaged.unlaid.is_empty(), "{:?}", damaged.unlaid);
    assert_eq!(damaged.unread.len(), 2, "{:?}", damaged.unread);
    // A lay passes over a file of its size in its place: the place is
    // named, to remove before the lay lays it again.
    let place = Store::at(directory.path()).place(&Digest::of(OPENED));
    assert!(
        damaged.unread[1].starts_with(&format!(
            "{} holds no file the manifest pins; remove it, and `{LAY}` lays it again: one/a.pdf: \
             {} bytes of SHA-256 {}, where the manifest pins",
            place.display(),
            OPENED.len(),
            Digest::of(&changed)
        )),
        "{}",
        damaged.unread[1]
    );
    assert_eq!(damaged.read.opened + damaged.read.refused, 0);
    let failed = std::panic::catch_unwind(|| held(&damaged)).expect_err("the gate fails");
    let failed = failed.downcast_ref::<String>().expect("its message");
    assert!(
        failed.contains(&format!(
            "remove each place named, and `{LAY} --tier release` lays them again"
        )),
        "{failed}"
    );
}

/// Verifies: REQ-PDF-247. Technique: scenario. Oracle: the gate's
/// definition -- it reads a full store offline: in a network of its own,
/// the loopback alone and no route, where any fetch fails at once, every
/// file chosen is read and opened.
#[test]
fn a_full_store_is_read_in_a_network_without_a_way_out() {
    isolated(Timeout::Start, || {
        let manifest = manifest_of(OPENED);
        let directory = atomos_testkit::shallow::directory("parse-gate-full").expect("a directory");
        put(directory.path(), OPENED, OPENED);
        let gated = gate(
            &manifest,
            &Laid::at(directory.path()),
            Reach::Whole,
            directory.path(),
        );
        held(&gated);
        assert_eq!(
            (gated.read.opened, gated.read.refused, gated.unlinked.len()),
            (2, 0, 0)
        );
    });
}

/// Verifies: REQ-PDF-33. Technique: scenario. Oracle: the gate's
/// definition -- before each file is read its path alone is named in a
/// file of its own, which a run that read every file removes, so that a
/// run an abort ended leaves the file it was reading named.
#[test]
fn the_file_being_read_is_named_where_an_abort_leaves_it() {
    let directory = atomos_testkit::shallow::directory("parse-gate").expect("a directory");
    let reading = Reading::said_in(directory.path());
    let named = directory.path().join("parse-gate-reading");
    reading.now("pdfjs/first.pdf");
    reading.now("verapdf/second file.pdf");
    // What an abort here would leave: the second file, and only it.
    assert_eq!(
        std::fs::read_to_string(&named).expect("named"),
        "verapdf/second file.pdf\n"
    );
    reading.ended();
    assert!(!named.exists());
}
