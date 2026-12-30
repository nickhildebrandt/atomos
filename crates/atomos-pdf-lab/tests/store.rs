// SPDX-License-Identifier: Apache-2.0

//! The store filled through the workspace's one fetch scheduler from files
//! hosted on the loopback, and read: a file fetched whole, a member of a
//! ZIP archive and of a tar archive packed with gzip, each archive fetched
//! once; a file whose bytes are not the manifest's never kept; and a file
//! changed in its place refused when it is read.

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;

use atomos_pdf_lab::manifest::{Digest, Entry, Gate};
use atomos_pdf_lab::store::{Error, Store};
use atomos_testkit::hosted::{Fault, Hosted};

use common::{corrupted_zip, gzip, scheduler, tar, zip};

/// The entry of `bytes` at `path`, from `origin` and `member`.
fn entry(path: &str, bytes: &[u8], origin: &str, member: Option<&str>) -> Entry {
    Entry {
        path: path.to_owned(),
        digest: Digest::of(bytes),
        size: u64::try_from(bytes.len()).expect("a size"),
        origin: origin.to_owned(),
        member: member.map(str::to_owned),
        gates: [Gate::Parse].into(),
    }
}

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// The paths `host` was asked for, in order.
fn asked(host: &Hosted) -> Vec<String> {
    host.heard()
        .into_iter()
        .map(|request| request.path)
        .collect()
}

/// Verifies: REQ-PDF-27. Technique: equivalence partitioning.
/// Oracle: the manifest's pins -- every kind of origin kept by its
/// digest, each archive fetched once for all it holds, a file in its place
/// not fetched again.
#[test]
fn every_kind_of_origin_is_kept_by_its_digest() {
    let host = Hosted::start();
    host.host("/plain.pdf", b"%PDF-plain".to_vec(), Fault::default());
    host.host(
        "/a.zip",
        zip(&[("d/z1.pdf", b"%PDF-z1"), ("z2.pdf", b"%PDF-z2")]),
        Fault::default(),
    );
    host.host(
        "/a.tar.gz",
        gzip(&tar(&[("other", b"x"), ("in/t.pdf", b"%PDF-t")])),
        Fault::default(),
    );
    let directory = directory();
    let store = Store::at(directory.path());
    let plain = entry("s/plain.pdf", b"%PDF-plain", &host.url("/plain.pdf"), None);
    let zipped = [
        entry(
            "s/z1.pdf",
            b"%PDF-z1",
            &host.url("/a.zip"),
            Some("d/z1.pdf"),
        ),
        entry("s/z2.pdf", b"%PDF-z2", &host.url("/a.zip"), Some("z2.pdf")),
    ];
    let tarred = entry(
        "s/t.pdf",
        b"%PDF-t",
        &host.url("/a.tar.gz"),
        Some("in/t.pdf"),
    );
    let all = [&plain, &zipped[0], &zipped[1], &tarred];
    let scheduler = scheduler();
    let filled = store.fill(&all, &scheduler);
    assert_eq!((filled.present, filled.fetched), (0, 4));
    assert!(filled.failed.is_empty(), "{:?}", filled.failed);
    for (each, bytes) in all
        .iter()
        .zip([&b"%PDF-plain"[..], b"%PDF-z1", b"%PDF-z2", b"%PDF-t"])
    {
        assert!(store.holds(each));
        assert_eq!(store.read(each).expect("its bytes"), bytes);
        let digest = each.digest.to_string();
        assert_eq!(
            store.place(&each.digest),
            directory
                .path()
                .join("sha256")
                .join(&digest[..2])
                .join(&digest)
        );
    }
    let mut paths = asked(&host);
    paths.sort();
    assert_eq!(paths, ["/a.tar.gz", "/a.zip", "/plain.pdf"]);
    let again = store.fill(&all, &scheduler);
    assert_eq!(
        (again.present, again.fetched, again.failed.len()),
        (4, 0, 0)
    );
    assert_eq!(asked(&host).len(), 3);
}

/// Verifies: REQ-PDF-27. Technique: equivalence partitioning by how a
/// lacked file ends (fetched whole, read from its archive, refused at its
/// origin, its archive refused) and a file the store holds. Oracle: the
/// store's definition -- a fill says each file it lacked as that file is
/// kept or fails, each once, with what failed, and nothing of a file it
/// holds already.
#[test]
fn a_fill_says_each_file_it_lacked_as_it_is_kept_or_fails() {
    let host = Hosted::start();
    host.host("/plain.pdf", b"%PDF-plain".to_vec(), Fault::default());
    host.host("/a.zip", zip(&[("z.pdf", b"%PDF-z")]), Fault::default());
    let refused = Fault {
        status: Some(404),
        ..Fault::default()
    };
    host.host("/gone.pdf", b"%PDF-gone".to_vec(), refused.clone());
    host.host("/gone.zip", zip(&[("y.pdf", b"%PDF-y")]), refused);
    let directory = directory();
    let store = Store::at(directory.path());
    let plain = entry("s/plain.pdf", b"%PDF-plain", &host.url("/plain.pdf"), None);
    let zipped = entry("s/z.pdf", b"%PDF-z", &host.url("/a.zip"), Some("z.pdf"));
    let gone = entry("s/gone.pdf", b"%PDF-gone", &host.url("/gone.pdf"), None);
    let unzipped = entry("s/y.pdf", b"%PDF-y", &host.url("/gone.zip"), Some("y.pdf"));
    assert_eq!(store.fill(&[&plain], &scheduler()).fetched, 1);
    let told = std::sync::Mutex::new(BTreeMap::new());
    let filled = store.fill_saying(
        &[&plain, &zipped, &gone, &unzipped],
        &scheduler(),
        &|entry, failed| {
            told.lock()
                .expect("the told files")
                .insert(entry.path.clone(), failed.map(ToString::to_string));
        },
    );
    let told = told.into_inner().expect("the told files");
    assert_eq!(
        told.keys().map(String::as_str).collect::<Vec<_>>(),
        ["s/gone.pdf", "s/y.pdf", "s/z.pdf"]
    );
    assert_eq!(told["s/z.pdf"], None);
    assert!(
        told["s/gone.pdf"]
            .as_deref()
            .is_some_and(|why| why.contains("/gone.pdf could not be had")),
        "{told:?}"
    );
    assert!(
        told["s/y.pdf"]
            .as_deref()
            .is_some_and(|why| why.contains("/gone.zip could not be had")),
        "{told:?}"
    );
    assert_eq!(
        (filled.present, filled.fetched, filled.failed.len()),
        (1, 1, 2)
    );
}

/// Verifies: REQ-PDF-27. Technique: fault injection.
/// Oracle: the manifest's pins -- what is not the pinned file is never
/// kept, and each failure is said with its file while the rest are
/// filled.
#[test]
fn what_is_not_the_manifest_s_file_is_never_kept() {
    let host = Hosted::start();
    let directory = directory();
    let store = Store::at(directory.path());
    // A tar archive cut inside its one member's data.
    let whole = tar(&[("cut.pdf", &[b'%'; 600])]);
    let served = [
        ("/changed.pdf", b"%PDF-PINNED".to_vec()),
        ("/b.zip", zip(&[("other.pdf", b"x")])),
        ("/u.7z", b"7z".to_vec()),
        ("/broken.zip", b"PK no archive".to_vec()),
        ("/n.tgz", gzip(&tar(&[("other", b"x")]))),
        ("/corrupted.zip", corrupted_zip("c.pdf", b"%PDF-c")),
        ("/cut.tar.gz", gzip(&whole[..700])),
        ("/plain.tar.gz", b"not gzip".to_vec()),
        ("/good.pdf", b"%PDF-good".to_vec()),
    ];
    for (path, bytes) in served {
        host.host(path, bytes, Fault::default());
    }
    let url = |path| host.url(path);
    let entries = [
        entry("s/changed.pdf", b"%PDF-pinned", &url("/changed.pdf"), None),
        entry("s/gone.pdf", b"%PDF-gone", &url("/gone.pdf"), None),
        entry(
            "s/missing.pdf",
            b"%PDF-m",
            &url("/b.zip"),
            Some("missing.pdf"),
        ),
        entry("s/u.pdf", b"%PDF-u", &url("/u.7z"), Some("u.pdf")),
        entry(
            "s/broken.pdf",
            b"%PDF-b",
            &url("/broken.zip"),
            Some("b.pdf"),
        ),
        entry("s/n.pdf", b"%PDF-n", &url("/none.zip"), Some("n.pdf")),
        entry("s/nt.pdf", b"%PDF-nt", &url("/n.tgz"), Some("nt.pdf")),
        entry("s/c.pdf", b"%PDF-c", &url("/corrupted.zip"), Some("c.pdf")),
        entry(
            "s/cut.pdf",
            &[b'%'; 600],
            &url("/cut.tar.gz"),
            Some("cut.pdf"),
        ),
        entry(
            "s/plain.pdf",
            b"%PDF-p",
            &url("/plain.tar.gz"),
            Some("plain.pdf"),
        ),
        entry("s/good.pdf", b"%PDF-good", &url("/good.pdf"), None),
    ];
    let all: Vec<&Entry> = entries.iter().collect();
    let filled = store.fill(&all, &scheduler());
    assert_eq!((filled.present, filled.fetched), (0, 1));
    let failed: BTreeMap<&str, &Error> = filled
        .failed
        .iter()
        .map(|(path, error)| (path.as_str(), error))
        .collect();
    assert_eq!(failed.len(), 10);
    for path in ["s/changed.pdf", "s/gone.pdf", "s/n.pdf"] {
        assert!(matches!(failed[path], Error::Fetched { .. }), "{path}");
    }
    for (path, why) in [
        ("s/missing.pdf", Some("no such member")),
        ("s/nt.pdf", Some("no such member")),
        (
            "s/u.pdf",
            Some("an archive of a kind the store does not read"),
        ),
        ("s/broken.pdf", None),
        ("s/c.pdf", None),
        ("s/cut.pdf", None),
        ("s/plain.pdf", None),
    ] {
        let Error::Archive { why: said, .. } = failed[path] else {
            panic!("{path}: {:?}", failed[path]);
        };
        if let Some(why) = why {
            assert_eq!(said, why, "{path}");
        }
    }
    for each in &entries[..10] {
        assert!(!store.holds(each), "{}", each.path);
    }
    assert!(store.holds(&entries[10]));
}

/// Verifies: REQ-PDF-27. Technique: fault injection.
/// Oracle: the manifest's pins -- a member whose bytes are not the pinned
/// file is never kept, and its mismatch is said with both digests.
#[test]
fn a_member_that_is_not_the_pinned_file_is_said_with_both_digests() {
    let host = Hosted::start();
    host.host(
        "/m.zip",
        zip(&[("m.pdf", b"%PDF-PINNED")]),
        Fault::default(),
    );
    let directory = directory();
    let store = Store::at(directory.path());
    let pinned = entry(
        "s/m.pdf",
        b"%PDF-pinned",
        &host.url("/m.zip"),
        Some("m.pdf"),
    );
    let filled = store.fill(&[&pinned], &scheduler());
    let [(_, error)] = &filled.failed[..] else {
        panic!("{:?}", filled.failed);
    };
    assert!(matches!(
        error,
        Error::Mismatch {
            size: 11,
            expected_size: 11,
            ..
        }
    ));
    assert!(
        error
            .to_string()
            .starts_with("s/m.pdf: 11 bytes of SHA-256 ")
    );
    assert!(!store.holds(&pinned));
}

/// Verifies: REQ-PDF-27. Technique: fault injection.
/// Oracle: the manifest's pins -- a file changed in its place after it
/// was kept is refused when read, and one never kept is no file.
#[test]
fn a_file_changed_in_its_place_is_refused_when_read() {
    let host = Hosted::start();
    host.host("/kept.pdf", b"%PDF-kept".to_vec(), Fault::default());
    let directory = directory();
    let store = Store::at(directory.path());
    let kept = entry("s/kept.pdf", b"%PDF-kept", &host.url("/kept.pdf"), None);
    assert_eq!(store.fill(&[&kept], &scheduler()).fetched, 1);
    std::fs::write(store.place(&kept.digest), b"%PDF-KEPT").expect("changed");
    assert!(
        store.holds(&kept),
        "a file of its size is trusted where it lies"
    );
    assert!(matches!(store.read(&kept), Err(Error::Mismatch { .. })));
    let never = entry("s/never.pdf", b"never", &host.url("/never.pdf"), None);
    assert!(matches!(
        store.read(&never),
        Err(Error::File {
            doing: "reading",
            ..
        })
    ));
}

/// Verifies: REQ-PDF-27. Technique: fault injection.
/// Oracle: the store's definition -- a place that cannot be made, or a
/// file that cannot be written and named there, is an error of the file,
/// and nothing is kept.
#[test]
fn a_store_that_cannot_be_written_keeps_nothing() {
    let host = Hosted::start();
    host.host(
        "/one.zip",
        zip(&[("one.pdf", b"%PDF-one")]),
        Fault::default(),
    );
    let directory = directory();
    let one = entry(
        "s/one.pdf",
        b"%PDF-one",
        &host.url("/one.zip"),
        Some("one.pdf"),
    );
    let blocked = directory.path().join("a-file");
    std::fs::write(&blocked, b"not a directory").expect("a file");
    let filled = Store::at(&blocked).fill(&[&one], &scheduler());
    assert!(matches!(
        &filled.failed[..],
        [(
            _,
            Error::File {
                doing: "making",
                ..
            }
        )]
    ));
    // A directory the file cannot be written in, and one, not empty, in
    // its place: the file is written beside its place and named it in one
    // step, the workspace's one replacement of a file's content.
    let store = Store::at(&directory.path().join("store"));
    let place = store.place(&one.digest);
    let shard = place.parent().expect("a place in a directory");
    std::fs::create_dir_all(shard).expect("a directory");
    std::fs::set_permissions(shard, std::fs::Permissions::from_mode(0o555)).expect("read-only");
    let filled = store.fill(&[&one], &scheduler());
    std::fs::set_permissions(shard, std::fs::Permissions::from_mode(0o755)).expect("writable");
    assert!(matches!(
        &filled.failed[..],
        [(
            _,
            Error::File {
                doing: "writing",
                ..
            }
        )]
    ));
    assert!(!place.exists());
    std::fs::create_dir_all(place.join("inside")).expect("a directory");
    let filled = store.fill(&[&one], &scheduler());
    assert!(matches!(
        &filled.failed[..],
        [(
            _,
            Error::File {
                doing: "writing",
                ..
            }
        )]
    ));
    assert!(place.join("inside").is_dir());
}
