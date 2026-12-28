// SPDX-License-Identifier: Apache-2.0

//! The store filled through the workspace's one fetch scheduler from files
//! hosted on the loopback, and read: a file fetched whole, a member of a
//! ZIP archive and of a tar archive packed with gzip, each archive fetched
//! once; a file whose bytes are not the manifest's never kept; and a file
//! changed in its place refused when it is read. A lay of what the store
//! lacks within the bound its bytes give, and the laid store read offline:
//! a file not laid named with the lay, one damaged refused by its digest.

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use atomos_oci::fetch::Settings;
use atomos_pdf_lab::manifest::{Digest, Entry, Gate};
use atomos_pdf_lab::store::{Error, LAY, Lacking, Laid, Progress, SAID_EVERY, Store, VARIABLE};
use atomos_testkit::hosted::{Fault, Hosted};

use common::{corrupted_zip, directory, gzip, scheduler, tar, zip};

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
    let ended = std::sync::Mutex::new(Vec::new());
    let filled = store.fill(&all, &scheduler, &|entry| {
        ended.lock().expect("the ends").push(entry.path.clone());
    });
    assert_eq!((filled.present, filled.fetched), (0, 4));
    // Each file the store lacked told once, as it ended.
    let mut ended = ended.into_inner().expect("the ends");
    ended.sort();
    assert_eq!(ended, ["s/plain.pdf", "s/t.pdf", "s/z1.pdf", "s/z2.pdf"]);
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
    let again = store.fill(&all, &scheduler, &|entry| {
        panic!("{} ended, which the store held", entry.path)
    });
    assert_eq!(
        (again.present, again.fetched, again.failed.len()),
        (4, 0, 0)
    );
    assert_eq!(asked(&host).len(), 3);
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
    let filled = store.fill(&all, &scheduler(), &|_| ());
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
    let filled = store.fill(&[&pinned], &scheduler(), &|_| ());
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
    assert_eq!(store.fill(&[&kept], &scheduler(), &|_| ()).fetched, 1);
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
    let filled = Store::at(&blocked).fill(&[&one], &scheduler(), &|_| ());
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the directory this test made, closed to provoke"
    )]
    std::fs::set_permissions(shard, std::fs::Permissions::from_mode(0o555)).expect("read-only");
    let filled = store.fill(&[&one], &scheduler(), &|_| ());
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the directory this test made, opened again"
    )]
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
    let filled = store.fill(&[&one], &scheduler(), &|_| ());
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

/// Verifies: REQ-PDF-247, REQ-PDF-27. Technique: equivalence partitioning.
/// Oracle: the lay's definition -- the files the store lacks are fetched
/// and kept, a lay that ends within a quarter of its bound says nothing on
/// the way, and a store that lacks nothing is laid at once, no host asked.
#[test]
fn a_lay_fetches_what_the_store_lacks_and_a_quick_one_says_nothing() {
    let host = Hosted::start();
    host.host("/one.pdf", b"%PDF-one".to_vec(), Fault::default());
    host.host("/two.pdf", b"%PDF-two".to_vec(), Fault::default());
    let directory = directory();
    let store = Store::at(directory.path());
    let one = entry("s/one.pdf", b"%PDF-one", &host.url("/one.pdf"), None);
    let two = entry("s/two.pdf", b"%PDF-two", &host.url("/two.pdf"), None);
    let mut said = Vec::new();
    let laid = store
        .lay(
            &[&one],
            &scheduler(),
            (Duration::MAX, SAID_EVERY),
            &mut |progress| {
                said.push(*progress);
            },
        )
        .expect("laid");
    assert_eq!((laid.present, laid.fetched, laid.failed.len()), (0, 1, 0));
    assert_eq!(store.lacking(&[&one, &two]), Lacking { files: 1, bytes: 8 });
    let laid = store
        .lay(
            &[&one, &two],
            &scheduler(),
            (Duration::MAX, SAID_EVERY),
            &mut |progress| {
                said.push(*progress);
            },
        )
        .expect("laid");
    assert_eq!((laid.present, laid.fetched), (1, 1));
    assert_eq!(said, []);
    let asked_before = asked(&host).len();
    let again = store
        .lay(
            &[&one, &two],
            &scheduler(),
            (Duration::MAX, SAID_EVERY),
            &mut |progress| {
                said.push(*progress);
            },
        )
        .expect("laid");
    assert_eq!((again.present, again.fetched), (2, 0));
    assert_eq!(asked(&host).len(), asked_before);
    assert_eq!(said, []);
    // Held to its job's deadline where that is the shorter: a lay given
    // none ends at once, where it stood said.
    host.host("/three.pdf", b"%PDF-three".to_vec(), Fault::default());
    let three = entry("s/three.pdf", b"%PDF-three", &host.url("/three.pdf"), None);
    let cut = store.lay(
        &[&three],
        &scheduler(),
        (Duration::ZERO, SAID_EVERY),
        &mut |progress| {
            said.push(*progress);
        },
    );
    assert!(
        matches!(
            cut,
            Err(Error::Overran(Progress {
                files: 0,
                of_files: 1,
                bound: Duration::ZERO,
                ..
            }))
        ),
        "{cut:?}"
    );
    assert_eq!(said, []);
}

/// Verifies: REQ-PDF-247. Technique: boundary value analysis.
/// Oracle: the bound's definition -- the files a store lacks, fetched by
/// themselves at their bytes and an archive that holds one at every file
/// of it, whole; the scheduler's longest for those bytes; where a lay
/// stands said in one line.
#[test]
fn a_lay_s_bound_is_sized_from_the_bytes_it_fetches() {
    let directory = directory();
    let store = Store::at(directory.path());
    let zipped = |name: &str, bytes: &[u8]| {
        entry(
            &format!("s/{name}"),
            bytes,
            "https://e.org/a.zip",
            Some(name),
        )
    };
    let (a, b) = (zipped("a.pdf", b"%PDF-aa"), zipped("b.pdf", b"%PDF-bbb"));
    let other = zipped("c.pdf", b"%PDF-c");
    let whole = entry("s/w.pdf", b"%PDF-whole", "https://e.org/w.pdf", None);
    let laid = Store::at(directory.path()).place(&b.digest);
    std::fs::create_dir_all(laid.parent().expect("a directory")).expect("made");
    std::fs::write(&laid, b"%PDF-bbb").expect("b laid");
    // b is held, but its archive is fetched whole for a: both counted.
    let lacking = store.lacking(&[&a, &b, &whole]);
    assert_eq!(
        lacking,
        Lacking {
            files: 2,
            bytes: 7 + 8 + 10
        }
    );
    // An archive whose every file is held is fetched for nothing.
    assert_eq!(
        store.lacking(&[&b, &whole]),
        Lacking {
            files: 1,
            bytes: 10
        }
    );
    assert_eq!(
        store.lacking(&[&a, &other]),
        Lacking {
            files: 2,
            bytes: 7 + 6
        }
    );
    let settings = Settings::default();
    assert_eq!(lacking.bound(&settings), settings.longest(25));
    let progress = Progress {
        files: 3,
        of_files: 40,
        bytes: 1024,
        of_bytes: 4096,
        after: settings.body_at_least,
        bound: settings.body_at_least * 4,
    };
    assert_eq!(
        progress.to_string(),
        format!(
            "3 of 40 files, 1024 of 4096 bytes, after {} s of {} s",
            settings.body_at_least.as_secs(),
            settings.body_at_least.as_secs() * 4
        )
    );
}

/// Verifies: REQ-PDF-247, REQ-PDF-27. Technique: error guessing.
/// Oracle: the laid store's definition -- read offline: no store named is
/// said with the lay, a file not laid is named with the lay that lays it,
/// one damaged in its place is refused by its digest, and one laid is
/// handed out as the manifest pins it.
#[test]
fn a_laid_store_names_the_lay_for_a_file_not_there_and_refuses_one_damaged() {
    for unnamed in [None, Some(std::ffi::OsString::new())] {
        let refused = Laid::named(unnamed);
        assert!(matches!(refused, Err(Error::Unnamed)), "{refused:?}");
        let said = Error::Unnamed.to_string();
        assert!(said.starts_with(VARIABLE) && said.contains(LAY), "{said}");
    }
    let directory = directory();
    let laid = Laid::named(Some(directory.path().as_os_str().to_owned())).expect("named");
    assert_eq!(laid.root(), directory.path());
    let one = entry("s/one.pdf", b"%PDF-one", "https://e.org/one.pdf", None);
    let unlaid = laid.read(&one);
    assert!(
        matches!(&unlaid, Err(Error::Unlaid { path, store }) if path == "s/one.pdf" && store == directory.path()),
        "{unlaid:?}"
    );
    assert!(
        unlaid
            .expect_err("not laid")
            .to_string()
            .ends_with(&format!("`{LAY}` lays the corpus there"))
    );
    let place = Store::at(directory.path()).place(&one.digest);
    std::fs::create_dir_all(place.parent().expect("a directory")).expect("made");
    std::fs::write(&place, b"%PDF-ONE").expect("damaged in its place");
    // Damaged where it lies, of its size: a lay passes over it, so the
    // place to remove is named, and the lay that lays it again.
    let damaged = laid.read(&one).expect_err("damaged");
    assert!(
        matches!(&damaged, Error::Damaged { place: named, source } if named == &place && matches!(**source, Error::Mismatch { .. })),
        "{damaged:?}"
    );
    let said = atomos_error::said(&damaged);
    assert!(
        said.starts_with(&format!(
            "{} holds no file the manifest pins; remove it, and `{LAY}` lays it again: s/one.pdf: 8 bytes of SHA-256 ",
            place.display()
        )),
        "{said}"
    );
    std::fs::write(&place, b"%PDF-one").expect("laid");
    assert_eq!(laid.read(&one).expect("its bytes"), b"%PDF-one");
    // A place that cannot be read as a file is said as such, not as unlaid.
    std::fs::remove_file(&place).expect("removed");
    std::fs::create_dir(&place).expect("a directory in its place");
    let unread = laid.read(&one);
    assert!(
        matches!(
            unread,
            Err(Error::File {
                doing: "reading",
                ..
            })
        ),
        "{unread:?}"
    );
}

/// Verifies: REQ-FORMAT-263. Technique: partition. Oracle: specification.
/// A file a manifest pins is the same pin through a reference to it, so
/// that a lab hands the store its entries or references to them alike.
#[test]
fn a_reference_to_a_pinned_file_pins_it_alike() {
    use atomos_pdf_lab::store::Pinned;

    let pinned = entry(
        "set/a.pdf",
        b"%PDF-a",
        "https://e.org/set.zip",
        Some("in/a.pdf"),
    );
    let through = &pinned;
    assert_eq!(Pinned::path(&through), "set/a.pdf");
    assert_eq!(Pinned::digest(&through), Digest::of(b"%PDF-a"));
    assert_eq!(Pinned::size(&through), 6);
    assert_eq!(Pinned::origin(&through), "https://e.org/set.zip");
    assert_eq!(Pinned::member(&through), Some("in/a.pdf"));
}
