// SPDX-License-Identifier: Apache-2.0

//! The store laid through the workspace's one fetch scheduler from files
//! hosted on the loopback, and read as laid: a lay fetches what the store
//! lacks and nothing else, says what it could not have, and past its bound
//! says where it stood; the laid store is read in a network without a way
//! out, a file not laid naming the lay, one damaged named by its place.

use std::path::Path;
use std::time::Duration;

use atomos_corpora::laid::{Laid, pinned};
use atomos_corpora::store::{Error, LAY, Pinned, SAID_EVERY, Store};
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_oci::fetch::{Scheduler, Settings};
use atomos_suites::{Suites, VARIABLE};
use atomos_testkit::hosted::{Fault, Hosted};
use atomos_testkit::network_namespace::isolated;
use atomos_testkit::timeout::Timeout;

/// The pin of `bytes`, named `name`, fetched from `origin`.
fn pin(name: &str, bytes: &[u8], origin: &str) -> Pinned {
    Pinned {
        name: name.to_owned(),
        origin: origin.to_owned(),
        member: None,
        sha256: atomos_cryptography::digest::content(bytes),
        size: u64::try_from(bytes.len()).expect("a size"),
    }
}

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// A scheduler that asks once, so it never pauses for a second attempt: a
/// file a test hosts wrongly is wrong at every attempt.
fn scheduler() -> Scheduler {
    Scheduler::new(
        Settings {
            attempts: 1,
            ..Settings::default()
        },
        Checked::Not(Unchecked::TestAuthority),
    )
}

/// `bytes` written in the store in `root` where `of` is laid.
fn put(root: &Path, of: &Pinned, bytes: &[u8]) {
    let place = Store::at(root).place(&of.sha256);
    std::fs::create_dir_all(place.parent().expect("its directory")).expect("made");
    std::fs::write(&place, bytes).expect("written in its place");
}

/// Verifies: REQ-CI-6180. Technique: equivalence partitioning. Oracle:
/// the pins -- every file the store lacks fetched by its digest and kept,
/// read back as laid; a warm lay asks no host; a file that cannot be had
/// is said, and the others are laid all the same.
#[test]
fn a_lay_fetches_what_the_store_lacks_and_a_warm_one_asks_nothing() {
    let host = Hosted::start();
    host.host("/one.tar.gz", b"one's cases".to_vec(), Fault::default());
    host.host("/two.tar.gz", b"two's cases".to_vec(), Fault::default());
    let one = pin("one", b"one's cases", &host.url("/one.tar.gz"));
    let two = pin("two", b"two's cases", &host.url("/two.tar.gz"));
    let gone = pin("gone", b"nowhere", &host.url("/gone.tar.gz"));
    let root = directory();
    let store = Store::at(root.path());
    let mut notes = Vec::new();
    let filled = store
        .lay(
            &[one.clone(), two.clone(), gone.clone()],
            &scheduler(),
            (Timeout::Answer.duration(), SAID_EVERY),
            &mut |progress| notes.push(*progress),
        )
        .expect("laid within its bound");
    assert_eq!((filled.present, filled.fetched), (0, 2));
    assert!(
        matches!(&filled.failed[..], [(named, Error::Fetched { name, .. })] if named == "gone" && name == "gone"),
        "{:?}",
        filled.failed
    );
    let said = atomos_error::said(&filled.failed[0].1);
    assert!(
        said.contains("its publisher's server, at ")
            && said.contains("the source's outage, not the tree's"),
        "{said}"
    );
    assert!(notes.is_empty(), "a quick lay says nothing on the way");
    let laid = Laid::at(root.path());
    assert_eq!(laid.read(&one).expect("one laid"), b"one's cases");
    assert_eq!(laid.read(&two).expect("two laid"), b"two's cases");
    let asked = host.heard().len();
    let warm = store
        .lay(
            &[one, two],
            &scheduler(),
            (Timeout::Answer.duration(), SAID_EVERY),
            &mut |_| panic!("a warm lay says nothing"),
        )
        .expect("a warm lay");
    assert_eq!((warm.present, warm.fetched, warm.failed.len()), (2, 0, 0));
    assert_eq!(host.heard().len(), asked, "a warm lay asks no host");
    assert_eq!(store.lacking(&[gone]).files, 1);
}

/// Verifies: REQ-CI-6180. Technique: boundary value analysis. Oracle: the
/// lay's bound -- a lay that cannot end within it says where it stood, and
/// one that runs on says so each period before.
#[test]
fn a_lay_past_its_bound_says_where_it_stood_and_a_slow_one_says_so_on_the_way() {
    let host = Hosted::start();
    // Ten bytes at five a second: two seconds, ten periods of the notes.
    let slow = Fault {
        slow: Some(5),
        ..Fault::default()
    };
    host.host("/slow.tar.gz", b"slow cases".to_vec(), slow);
    let one = pin("slow", b"slow cases", &host.url("/slow.tar.gz"));
    // The lay past its bound leaves its fetch running: a store of its own,
    // so that no second lay writes the same place beside it.
    let bounded = directory();
    let overran = Store::at(bounded.path())
        .lay(
            std::slice::from_ref(&one),
            &scheduler(),
            (Duration::ZERO, SAID_EVERY),
            &mut |_| {},
        )
        .expect_err("no time at all");
    assert!(
        matches!(overran, Error::Overran(progress) if progress.of_files == 1 && progress.files == 0),
        "{overran:?}"
    );
    let mut notes = Vec::new();
    let root = directory();
    let filled = Store::at(root.path())
        .lay(
            &[one],
            &scheduler(),
            (Timeout::Answer.duration(), Duration::from_millis(200)),
            &mut |progress| notes.push(*progress),
        )
        .expect("ended within its bound");
    assert_eq!((filled.present, filled.fetched), (0, 1), "{filled:?}");
    assert!(filled.failed.is_empty(), "{filled:?}");
    assert!(!notes.is_empty(), "a lay that runs on says where it stands");
    assert!(
        notes
            .iter()
            .all(|note| note.of_files == 1 && note.of_bytes == 10),
        "{notes:?}"
    );
    assert!(
        notes[0]
            .to_string()
            .starts_with("0 of 1 files, 0 of 10 bytes, after "),
        "{}",
        notes[0]
    );
}

/// Verifies: REQ-CI-6180. Technique: error guessing. Oracle: the laid
/// store's definition -- no store named says how one is laid, a file not
/// laid names the lay, a file in its place that is not the pinned one is
/// refused by its digest and names the place to remove, a name the table
/// does not pin is said so.
#[test]
fn a_file_not_laid_names_the_lay_and_one_damaged_names_its_place() {
    let unnamed = pinned("w3c-xml", None).expect_err("no store named");
    assert!(matches!(unnamed, Error::Unnamed));
    assert!(atomos_error::said(&unnamed).contains(LAY));
    assert!(matches!(Laid::named(Some("".into())), Err(Error::Unnamed)));
    let root = directory();
    let one = pin("one", b"the cases", "https://example.org/one.tar.gz");
    let laid = Laid::named(Some(root.path().into())).expect("named");
    assert_eq!(laid.root(), root.path());
    let unlaid = laid.read(&one).expect_err("nothing laid");
    assert!(
        matches!(&unlaid, Error::Unlaid { name, .. } if name == "one"),
        "{unlaid:?}"
    );
    assert!(atomos_error::said(&unlaid).contains(LAY));
    put(root.path(), &one, b"the casez");
    let damaged = laid.read(&one).expect_err("damaged");
    let place = Store::at(root.path()).place(&one.sha256);
    assert!(
        matches!(&damaged, Error::Damaged { place: named, size: 9, .. } if *named == place),
        "{damaged:?}"
    );
    let said = atomos_error::said(&damaged);
    assert!(said.contains("remove it") && said.contains(LAY), "{said}");
    let suites = Suites::pinned().expect("the table");
    assert!(matches!(
        laid.suite(&suites, "no-such-suite"),
        Err(Error::Unpinned(name)) if name == "no-such-suite"
    ));
    let unreadable = Store::at(root.path()).place(&pin("x", b"x", "-").sha256);
    std::fs::create_dir_all(&unreadable).expect("a directory where a file goes");
    assert!(matches!(
        laid.read(&pin("x", b"x", "-")),
        Err(Error::File { .. })
    ));
}

/// Verifies: REQ-CI-6180. Technique: equivalence partitioning. Oracle:
/// the pins -- a full store is read whole in a network of the test's own
/// with no way out, the collection by its name as the table pins it.
#[test]
fn a_full_store_is_read_with_no_network_at_all() {
    let suites = Suites::pinned().expect("the table");
    let suite = suites.named("w3c-xml").expect("the W3C's XML suite");
    let root = directory();
    // A file of the pinned size, laid in the place of another digest, and
    // read where the pin is asked of a store that holds the pinned file:
    // the store's own pin is what the test holds the bytes to.
    let bytes = b"cases laid before the test".to_vec();
    let mut held = Pinned::from(suite);
    held.sha256 = atomos_cryptography::digest::content(&bytes);
    held.size = u64::try_from(bytes.len()).expect("a size");
    put(root.path(), &held, &bytes);
    isolated(Timeout::Start, || {
        assert_eq!(
            Laid::at(root.path()).read(&held).expect("read offline"),
            bytes
        );
        let unlaid = pinned("w3c-xml", Some(root.path().into())).expect_err("not laid here");
        assert!(matches!(unlaid, Error::Unlaid { name, .. } if name == "w3c-xml"));
    });
    assert_eq!(VARIABLE, "ATOMOS_CORPORA");
}

/// Verifies: REQ-CI-6180. Technique: partition, fault-injection. Oracle:
/// the store's definition -- a file fetched before is kept at its pin's
/// place, so that a lay asks its publisher nothing (here none serves it);
/// a file that is no pin's, and one that cannot be read, refused by name.
#[test]
fn a_file_fetched_before_is_taken_into_its_place_and_not_fetched_again() {
    let host = Hosted::start();
    let one = pin("one", b"one's cases", &host.url("/served-by-nobody.tar.gz"));
    let elsewhere = directory();
    let fetched = elsewhere.path().join("one.tar.gz");
    std::fs::write(&fetched, b"one's cases").expect("written");
    let root = directory();
    let store = Store::at(root.path());
    assert_eq!(
        store
            .take(&fetched, std::slice::from_ref(&one))
            .expect("taken"),
        "one"
    );
    let filled = store
        .lay(
            std::slice::from_ref(&one),
            &scheduler(),
            (Timeout::Answer.duration(), SAID_EVERY),
            &mut |_| {},
        )
        .expect("nothing lacking");
    assert_eq!((filled.present, filled.fetched), (1, 0), "{filled:?}");
    assert_eq!(
        Laid::at(root.path()).read(&one).expect("read"),
        b"one's cases"
    );
    let other = elsewhere.path().join("other.tar.gz");
    std::fs::write(&other, b"other cases").expect("written");
    let untaken = store
        .take(&other, std::slice::from_ref(&one))
        .expect_err("no pin's");
    assert!(
        matches!(&untaken, Error::Untaken { size: 11, .. }),
        "{untaken:?}"
    );
    let gone = store
        .take(&elsewhere.path().join("gone"), &[one])
        .expect_err("no such file");
    assert!(matches!(gone, Error::File { .. }), "{gone:?}");
}
