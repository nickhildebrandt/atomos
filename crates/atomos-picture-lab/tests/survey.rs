// SPDX-License-Identifier: Apache-2.0

//! The survey over sources hosted on the loopback in place of GitHub and
//! the publishers: each kind of listing, a file two sources give held once,
//! a file that cannot be had and one the table cannot hold said, the table
//! written read back; and the one store of the pinned corpora filled with
//! the picture corpus's files, a file whose bytes are not the ones pinned
//! refused.

mod common;

use std::collections::BTreeSet;

use atomos_corpora::store::{Error as Unhad, Store};
use atomos_pdf_lab::manifest::Digest;
use atomos_pdf_lab::survey::{Error as Unlisted, Hosts};
use atomos_picture_lab::manifest::{Entry, Manifest, Purpose};
use atomos_picture_lab::survey::{ENDS, Error, is_picture, survey, written};
use atomos_testkit::hosted::{Fault, Hosted};

use common::{scheduler, tar_gz, zip};

/// The terms of the tests' sources.
const TERMS: &str = "open\tyes\t-\tfree to share\n";

/// The hosts of the survey on `host`.
fn hosts(host: &Hosted) -> Hosts {
    Hosts {
        codeload: host.url("/codeload"),
        raw: host.url("/raw"),
        hayro: host.url("/assets"),
    }
}

/// The sources table of a source of each listing, the archive's and the
/// named files' on `host`.
fn sources(host: &Hosted) -> (String, String) {
    (
        format!(
            "suite\topen\tv1\thttps://github.com/o/suite\ttree png\tconformance\tx\n\
             photos\topen\t2026-12-28\thttps://e.org/photos\tfiles\tspeed,colour\tx\n\
             zipped\topen\t1.0\thttps://e.org/zipped\tarchive {}\tspeed\tx\n\
             part\topen\t2.0\thttps://e.org/part\tarchive {} part/in\tspeed\tx\n",
            host.url("/set.zip"),
            host.url("/part.tar.gz")
        ),
        format!(
            "photos\tbig.jpg\t{}\nphotos\tgone.jpg\t{}\n",
            host.url("/big.jpg"),
            host.url("/gone.jpg")
        ),
    )
}

/// On `host`: the suite's tree with a picture, a profile named in capitals,
/// a text and a picture outside its path; one photo of the two named; and
/// an archive with the suite's picture again, a WebP file, an empty file
/// and a text; and an archive with a picture beneath the path its source
/// names and one beside it.
fn host_every_listing(host: &Hosted) {
    host.host(
        "/codeload/o/suite/tar.gz/v1",
        tar_gz(
            "suite-v1",
            &[
                ("png/basn0g01.png", b"\x89PNG-1"),
                ("png/sub/display P3.ICC", b"acsp-p3"),
                ("png/readme.txt", b"words"),
                ("other/c.png", b"\x89PNG-c"),
            ],
        ),
        Fault::default(),
    );
    host.host("/big.jpg", b"\xff\xd8big".to_vec(), Fault::default());
    host.host(
        "/set.zip",
        zip(&[
            ("set/again.png", b"\x89PNG-1"),
            ("set/one.webp", b"RIFF-webp"),
            ("set/empty.png", b""),
            ("set/notes.txt", b"words"),
        ]),
        Fault::default(),
    );
    host.host(
        "/part.tar.gz",
        tar_gz(
            "part",
            &[("in/a.png", b"\x89PNG-in"), ("out/b.png", b"\x89PNG-out")],
        ),
        Fault::default(),
    );
}

/// Verifies: REQ-FORMAT-264. Technique: partition. Oracle: specification.
/// The listings partitioned; the survey's definition (the module's
/// documentation) gives a tree's
/// pictures and profiles beneath its path, by their ends in any case, with
/// their raw origins, escaped as a URL's path holds them; a named file
/// from its URL; an archive's pictures as its members, only those beneath
/// the path its source names where it names one; a file given twice
/// held once under its first path with the purposes of both; a file that
/// cannot be had, and one the table cannot hold, left out and said; the
/// table written read back as the same files, and an entry it cannot
/// hold not written.
#[test]
fn every_listing_is_surveyed_and_its_table_reads_back() {
    let host = Hosted::start();
    host_every_listing(&host);
    let (sources, files) = sources(&host);
    let manifest = Manifest::read_sources(TERMS, &sources, &files).expect("the sources");
    let surveyed = survey(&manifest, &scheduler(), &hosts(&host)).expect("surveyed");
    let set = host.url("/set.zip");
    let expected = [
        (
            "suite/basn0g01.png",
            &b"\x89PNG-1"[..],
            host.url("/raw/o/suite/v1/png/basn0g01.png"),
            None,
            BTreeSet::from([Purpose::Conformance, Purpose::Speed]),
        ),
        (
            "suite/sub/display P3.ICC",
            b"acsp-p3",
            host.url("/raw/o/suite/v1/png/sub/display%20P3.ICC"),
            None,
            BTreeSet::from([Purpose::Conformance]),
        ),
        (
            "photos/big.jpg",
            b"\xff\xd8big",
            host.url("/big.jpg"),
            None,
            BTreeSet::from([Purpose::Speed, Purpose::Colour]),
        ),
        (
            "zipped/set/one.webp",
            b"RIFF-webp",
            set.clone(),
            Some("set/one.webp".to_owned()),
            BTreeSet::from([Purpose::Speed]),
        ),
        (
            "part/part/in/a.png",
            b"\x89PNG-in",
            host.url("/part.tar.gz"),
            Some("part/in/a.png".to_owned()),
            BTreeSet::from([Purpose::Speed]),
        ),
    ]
    .map(|(path, bytes, origin, member, purposes)| Entry {
        path: path.to_owned(),
        digest: Digest::of(bytes),
        size: u64::try_from(bytes.len()).expect("a size"),
        origin,
        member,
        purposes,
    });
    assert_eq!(surveyed.entries, expected);
    assert_eq!(surveyed.unfetched.len(), 1, "{:?}", surveyed.unfetched);
    assert_eq!(surveyed.unfetched[0].0, host.url("/gone.jpg"));
    assert_eq!(
        surveyed.refused,
        [(
            "zipped/set/empty.png".to_owned(),
            "\"0\" is not a size in bytes above nought".to_owned()
        )]
    );
    assert_eq!(
        surveyed.repeated.iter().collect::<Vec<_>>(),
        [(&"zipped".to_owned(), &1)]
    );
    let said = surveyed.said();
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(said[0].starts_with(&format!(
        "left out, as it could not be had: {}: ",
        host.url("/gone.jpg")
    )));
    assert_eq!(
        said[1..],
        [
            "left out, as the table cannot hold it: zipped/set/empty.png: \"0\" is not a size in bytes above nought",
            "zipped: 1 files given already, held once",
        ]
    );
    let table = written(&surveyed.entries).expect("written");
    assert!(table.contains("@generated by `cargo xtask picture-corpus update`"));
    let read = Manifest::read(TERMS, &sources, &files, &table).expect("the table reads");
    assert_eq!(read.entries(), &expected[..]);
    // An entry the table cannot hold, which the survey refuses before.
    let mut tabbed = expected[0].clone();
    tabbed.origin.push_str("\tx");
    let unwritten = written(&[tabbed]);
    assert!(
        matches!(unwritten, Err(Error::Unwritable(_))),
        "{unwritten:?}"
    );
}

/// Verifies: REQ-FORMAT-264. Technique: partition. Oracle: specification.
/// The names' ends partitioned: the ends the survey takes, in any case; a
/// name that only holds one, or ends otherwise, none.
#[test]
fn pictures_are_told_by_their_ends() {
    for end in ENDS {
        assert!(is_picture(&format!("a{end}")), "{end}");
        assert!(
            is_picture(&format!("dir/A{}", end.to_ascii_uppercase())),
            "{end}"
        );
        assert!(!is_picture(&format!("a{end}.txt")), "{end}");
    }
    assert!(!is_picture("png"));
    assert!(!is_picture("a.pdf"));
}

/// Verifies: REQ-FORMAT-264. Technique: fault-injection. Oracle: specification.
/// The survey's definition: a source that cannot be listed at all is the
/// survey's error, naming it.
#[test]
fn a_source_that_cannot_be_listed_is_said() {
    let host = Hosted::start();
    let sources = format!(
        "zipped\topen\t1.0\thttps://e.org/zipped\tarchive {}\tspeed\tx\n",
        host.url("/none.zip")
    );
    let manifest = Manifest::read_sources(TERMS, &sources, "").expect("the sources");
    let refused = survey(&manifest, &scheduler(), &hosts(&host)).expect_err("nothing hosted");
    assert!(
        matches!(&refused, Error::Listing(Unlisted::Fetched { source_name, .. }) if source_name == "zipped"),
        "{refused:?}"
    );
    let tree = "suite\topen\tv1\thttps://e.org/suite\ttree .\tspeed\tx\n";
    let manifest = Manifest::read_sources(TERMS, tree, "").expect("the sources");
    let refused = survey(&manifest, &scheduler(), &hosts(&host)).expect_err("not GitHub");
    assert!(
        matches!(&refused, Error::Listing(Unlisted::NotGitHub { .. })),
        "{refused:?}"
    );
}

/// Verifies: REQ-FORMAT-263. Technique: fault-injection. Oracle: specification.
/// The store's definition (`atomos_corpora::store`): a picture
/// corpus file is kept and read back where its bytes are the ones pinned,
/// as a file of its own and as a member of an archive; a file whose bytes
/// differ from the pinned digest is refused -- by the scheduler's check of
/// the digest it is asked for where it is fetched by itself, by the
/// store's where it is a member -- and kept nowhere.
#[test]
fn the_store_keeps_a_picture_only_by_its_pinned_digest() {
    let host = Hosted::start();
    host.host("/a.png", b"\x89PNG-a".to_vec(), Fault::default());
    host.host(
        "/set.tar.gz",
        tar_gz("set", &[("b.png", b"\x89PNG-b"), ("d.png", b"\x89PNG-y")]),
        Fault::default(),
    );
    host.host("/changed.png", b"\x89PNG-x".to_vec(), Fault::default());
    let entry = |path: &str, pinned: &[u8], origin: &str, member: Option<&str>| Entry {
        path: path.to_owned(),
        digest: Digest::of(pinned),
        size: u64::try_from(pinned.len()).expect("a size"),
        origin: host.url(origin),
        member: member.map(str::to_owned),
        purposes: BTreeSet::from([Purpose::Speed]),
    };
    let alone = entry("s/a.png", b"\x89PNG-a", "/a.png", None);
    let member = entry("s/b.png", b"\x89PNG-b", "/set.tar.gz", Some("set/b.png"));
    let changed = entry("s/c.png", b"\x89PNG-c", "/changed.png", None);
    let changed_member = entry("s/d.png", b"\x89PNG-d", "/set.tar.gz", Some("set/d.png"));
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let (alone, member, changed, changed_member) = (
        alone.pinned(),
        member.pinned(),
        changed.pinned(),
        changed_member.pinned(),
    );
    let store = Store::at(directory.path());
    let mut filled = store.fill(
        &[
            alone.clone(),
            member.clone(),
            changed.clone(),
            changed_member.clone(),
        ],
        &scheduler(),
        &|_| (),
    );
    assert_eq!(filled.fetched, 2);
    filled.failed.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(filled.failed.len(), 2, "{:?}", filled.failed);
    assert!(
        matches!(&filled.failed[0], (path, Unhad::Fetched { .. }) if path == "s/c.png"),
        "{:?}",
        filled.failed
    );
    assert!(
        matches!(&filled.failed[1], (path, Unhad::Mismatch { expected, .. })
            if path == "s/d.png" && *expected == Digest::of(b"\x89PNG-d").to_string()),
        "{:?}",
        filled.failed
    );
    assert!(!store.holds(&changed_member));
    assert_eq!(store.read(&alone).expect("kept"), b"\x89PNG-a");
    assert_eq!(store.read(&member).expect("kept"), b"\x89PNG-b");
    assert!(!store.holds(&changed));
    assert!(!store.place(&changed.sha256).exists());
    let again = store.fill(&[alone, member], &scheduler(), &|_| ());
    assert_eq!((again.present, again.fetched), (2, 0));
}
