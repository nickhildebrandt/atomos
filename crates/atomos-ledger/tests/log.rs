// SPDX-License-Identifier: Apache-2.0

//! A log of the engine as its writer and its readers meet it: appended,
//! proven, pruned, anchored, cut off by a power loss anywhere in an
//! append, and refused where its store or its signer is not what it
//! says.

mod common;

use std::cell::Cell;
use std::io;
use std::path::Path;
use std::rc::Rc;

use atomos_cryptography::signature::Namespace;
use atomos_ledger::anchor::{Asked, BEGUN, Reading};
use atomos_ledger::checkpoint::{self, Checkpoint};
use atomos_ledger::hash;
use atomos_ledger::key::{Composite, Refused, Signer, Verifier};
use atomos_ledger::log::{Error, Log, MOST, Reader, Verified};
use atomos_ledger::proof::{Error as Unproven, Made, verify_consistency, verify_inclusion};
use atomos_ledger::store::{Created, Directory, Store, Swapped};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

use common::ORIGIN;

/// The log in `root`, signed by the tests' signer.
fn opened(root: &Path) -> Log<Directory, Composite> {
    Log::open(
        Directory::open(root).expect("a store"),
        common::signer(),
        ORIGIN,
    )
    .expect("a log")
}

/// `count` entries, each its number from `from` written out.
fn entries(from: u64, count: u64) -> Vec<Vec<u8>> {
    (from..from + count)
        .map(|number| format!("entry {number}").into_bytes())
        .collect()
}

fn borrowed(entries: &[Vec<u8>]) -> Vec<&[u8]> {
    entries.iter().map(Vec::as_slice).collect()
}

/// `count` entries from `from` that no other holds within it: `<entry
/// 0000005>` is in no `<entry 0000050>`.
fn marked(from: u64, count: u64) -> Vec<Vec<u8>> {
    (from..from + count)
        .map(|number| format!("<entry {number:07}>").into_bytes())
        .collect()
}

/// Every byte of every file below `root`, the store's own files with them,
/// read by listing the directory -- not through the engine.
fn held(root: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path);
            } else {
                bytes.extend(std::fs::read(&path).expect("a file"));
            }
        }
    }
    bytes
}

/// Whether `needle` is anywhere in `bytes`.
fn holds(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

#[test]
fn every_entry_appended_is_read_back_and_proven_in_every_later_head() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut log = opened(&directory.path().join("log"));
    assert_eq!(log.reader().checkpoint().size, 0);
    let verifier = Verifier::of(&common::signer()).expect("a verifier");
    let mut heads = vec![log.reader().checkpoint().clone()];
    let mut written = Vec::new();
    // Across a tile's end, within one, and over a full tile at once.
    for count in [300, 5, 1, 260, 0, 70_000 - 566] {
        let batch = entries(written.len() as u64, count);
        let head = log
            .append(&borrowed(&batch), None)
            .expect("appended")
            .clone();
        written.extend(batch);
        assert_eq!(head.size, written.len() as u64);
        // What readers fetch is the head, signed and verified.
        assert_eq!(
            checkpoint::verified(log.reader().note(), ORIGIN, std::slice::from_ref(&verifier)),
            Ok(head.clone())
        );
        heads.push(head);
    }
    let last = heads.last().expect("a head").clone();
    for index in [0, 1, 255, 256, 299, 300, 565, 566, 65_535, 65_536, 69_999] {
        let entry = log.reader().entry(index).expect("an entry");
        assert_eq!(entry, written[usize::try_from(index).expect("small")]);
        let proof = log.reader().inclusion(index, last.size).expect("a proof");
        assert_eq!(
            verify_inclusion(index, last.size, &hash::leaf(&entry), &proof, &last.root),
            Ok(())
        );
    }
    for first in heads.iter().filter(|first| first.size > 0) {
        for second in heads.iter().filter(|second| second.size >= first.size) {
            let proof = log
                .reader()
                .consistency(first.size, second.size)
                .expect("a proof");
            assert_eq!(
                verify_consistency(first.size, second.size, &first.root, &second.root, &proof),
                Ok(()),
                "{} to {}",
                first.size,
                second.size
            );
            assert_eq!(log.reader().root(first.size).expect("a root"), first.root);
        }
    }
    assert_eq!(
        log.reader().verify().expect("verified"),
        Verified {
            entries: 70_000,
            pruned: 0
        }
    );
    // tlog-tiles' tree of 70,000: the partial tiles its checkpoint needs,
    // and none of a tile that is full.
    let root = directory.path().join("log");
    for path in [
        "tile/0/272",
        "tile/0/273.p/112",
        "tile/1/000",
        "tile/1/001.p/17",
        "tile/2/000.p/1",
        "tile/entries/273.p/112",
    ] {
        assert!(root.join(path).is_file(), "{path}");
    }
    assert!(!root.join("tile/0/000.p").exists());
    // Reopened, the log is the one it was.
    drop(log);
    let log = opened(&root);
    assert_eq!(log.reader().checkpoint(), &last);
    assert_eq!(
        log.reader().entry(69_999).expect("an entry"),
        written[69_999]
    );
}

proptest! {
    // Each case signs a checkpoint per append with ML-DSA-87 and P-384 and
    // writes its tiles synced: a tenth of the tier's cases covers the
    // shapes of a few hundred leaves.
    #![proptest_config(atomos_testkit::properties::with_cases(
        (atomos_testkit::properties::configuration().cases / 10).max(8)
    ))]
    #[test]
    fn appending_never_changes_an_earlier_leaf_and_every_two_heads_are_consistent(
        batches in proptest::collection::vec(0u64..300, 1..6),
    ) {
        let directory = tempfile::tempdir().expect("a directory");
        let mut log = opened(&directory.path().join("log"));
        let mut heads = vec![log.reader().checkpoint().clone()];
        let mut size = 0;
        for count in batches {
            log.append(&borrowed(&entries(size, count)), None).expect("appended");
            size += count;
            heads.push(log.reader().checkpoint().clone());
            for earlier in heads.iter().filter(|earlier| earlier.size > 0) {
                prop_assert_eq!(log.reader().root(earlier.size).expect("a root"), earlier.root);
                let proof = log.reader().consistency(earlier.size, size).expect("a proof");
                prop_assert_eq!(
                    verify_consistency(earlier.size, size, &earlier.root, &log.reader().checkpoint().root, &proof),
                    Ok(())
                );
            }
            for index in (0..size).step_by(37) {
                prop_assert_eq!(log.reader().entry(index).expect("an entry"), entries(index, 1).remove(0));
            }
        }
        // Every two heads, proven from the grown tree.
        for first in heads.iter().filter(|first| first.size > 0) {
            for second in heads.iter().filter(|second| second.size >= first.size) {
                let proof = log.reader().consistency(first.size, second.size).expect("a proof");
                prop_assert_eq!(
                    verify_consistency(first.size, second.size, &first.root, &second.root, &proof),
                    Ok(())
                );
            }
        }
        prop_assert!(log.reader().verify().is_ok());
    }
}

/// A store whose every call after the first `left` fails, as a power cut
/// leaves a writer: what was done before it durable, nothing after it.
#[derive(Debug)]
struct Cut<S: Store> {
    store: S,
    left: Rc<Cell<usize>>,
}

impl<S: Store> Cut<S> {
    fn step(&self) -> io::Result<()> {
        match self.left.get() {
            0 => Err(io::Error::other("the power was cut")),
            left => {
                self.left.set(left - 1);
                Ok(())
            }
        }
    }
}

impl<S: Store> Store for Cut<S> {
    fn read(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        self.step()?;
        self.store.read(key)
    }

    fn create(&self, key: &str, bytes: &[u8]) -> io::Result<Created> {
        self.step()?;
        self.store.create(key, bytes)
    }

    fn remove(&self, key: &str) -> io::Result<()> {
        self.step()?;
        self.store.remove(key)
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.step()?;
        self.store.list(prefix)
    }

    fn head(&self) -> io::Result<Option<Vec<u8>>> {
        self.step()?;
        self.store.head()
    }

    fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> io::Result<Swapped> {
        self.step()?;
        self.store.swap(expected, head)
    }
}

/// A power cut after every step of an append in turn: the head is the one
/// before or the one after, whole and verified, and the next append --
/// of other entries at the same places -- replaces what the cut-off one
/// left beyond the head.
#[test]
fn a_power_cut_anywhere_in_an_append_leaves_a_valid_head_and_the_next_append_mends_it() {
    let (mut before, mut after) = (0, 0);
    for steps in 0.. {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("log");
        let mut log = opened(&root);
        log.append(&borrowed(&entries(0, 250)), None)
            .expect("appended");
        log.begin_anew(&[b"anchored"], Reading::Counted(3))
            .expect("begun");
        let old = log.reader().checkpoint().clone();
        drop(log);
        let left = Rc::new(Cell::new(usize::MAX));
        let mut log = Log::open(
            Cut {
                store: Directory::open(&root).expect("a store"),
                left: Rc::clone(&left),
            },
            common::signer(),
            ORIGIN,
        )
        .expect("a log");
        left.set(steps);
        // Across the end of the first tile: its full form, a partial of
        // the next and the first hash of level 1.
        let appended = log
            .append(&borrowed(&entries(1000, 20)), Some(Reading::Counted(4)))
            .cloned();
        drop(log);
        let log = opened(&root);
        if appended.is_ok() {
            // Every step done: the cut came after the append.
            assert_eq!(log.reader().checkpoint().size, 271);
            after += 1;
            break;
        }
        let head = log.reader().checkpoint().clone();
        if head == old {
            before += 1;
        } else {
            // Cut after the swap, in taking away the partial forms.
            assert_eq!((head.size, head.anchored), (271, Some(5)));
            after += 1;
        }
        assert!(log.reader().verify().is_ok(), "{steps} steps");
        drop(log);
        // Other entries at the places the cut-off append wrote.
        let mut log = opened(&root);
        let grown = log
            .append(&borrowed(&entries(2000, 30)), None)
            .expect("the next append")
            .clone();
        assert_eq!(grown.size, head.size + 30);
        assert_eq!(
            log.reader().verify().expect("verified"),
            Verified {
                entries: grown.size,
                pruned: 0
            }
        );
        let proof = log
            .reader()
            .consistency(old.size, grown.size)
            .expect("a proof");
        assert_eq!(
            verify_consistency(old.size, grown.size, &old.root, &grown.root, &proof),
            Ok(())
        );
    }
    // The cut fell before the swap at every write, and after it.
    assert!(before >= 6, "{before} cuts before the swap");
    assert!(after >= 2, "{after} cuts after it");
}

#[test]
fn a_pruned_range_loses_its_entries_and_keeps_every_proof_above_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut log = opened(&directory.path().join("log"));
    log.append(&borrowed(&entries(0, 600)), None)
        .expect("appended");
    let head = log.reader().checkpoint().clone();
    let middle = log.reader().root(512).expect("a root");
    assert!(matches!(
        log.prune(601),
        Err(Error::Beyond {
            asked: 601,
            size: 600
        })
    ));
    log.prune(520).expect("pruned");
    // Two whole tiles below 520 went, the third, reaching past it, stayed.
    assert!(
        matches!(log.reader().entry(0), Err(Error::Absent { key }) if key == "tile/entries/000")
    );
    assert!(matches!(log.reader().entry(511), Err(Error::Absent { .. })));
    assert_eq!(
        log.reader().entry(512).expect("kept"),
        entries(512, 1).remove(0)
    );
    let proof = log.reader().inclusion(530, head.size).expect("a proof");
    assert_eq!(
        verify_inclusion(
            530,
            head.size,
            &hash::leaf(&log.reader().entry(530).expect("kept")),
            &proof,
            &head.root
        ),
        Ok(())
    );
    assert_eq!(
        log.reader().root(512).expect("a root above the tiles"),
        middle
    );
    let proof = log.reader().consistency(512, 600).expect("a proof");
    assert_eq!(
        verify_consistency(512, 600, &middle, &head.root, &proof),
        Ok(())
    );
    assert!(matches!(
        log.reader().inclusion(3, 600),
        Err(Error::Absent { .. })
    ));
    assert_eq!(
        log.reader().verify().expect("verified"),
        Verified {
            entries: 88,
            pruned: 512
        }
    );
    // Every entry from the minimum on is handed out, each bundle held to
    // its leaves; one in a pruned tile is gone; none beyond the log.
    assert_eq!(
        log.reader().entries(520).expect("from the minimum"),
        entries(520, 80)
    );
    assert_eq!(
        log.reader()
            .entries(512)
            .expect("the tile reaching past it"),
        entries(512, 88)
    );
    assert_eq!(
        log.reader().entries(600).expect("none"),
        Vec::<Vec<u8>>::new()
    );
    assert!(matches!(
        log.reader().entries(511),
        Err(Error::Absent { key }) if key == "tile/entries/001"
    ));
    assert!(matches!(
        log.reader().entries(601),
        Err(Error::Beyond {
            asked: 601,
            size: 600
        })
    ));
    // The log grows on above the pruned range.
    log.append(&borrowed(&entries(600, 10)), None)
        .expect("appended");
    assert_eq!(log.reader().verify().expect("verified").entries, 98);
    assert_eq!(
        log.reader().entries(0).map_err(|error| error.to_string()),
        Err("tile/entries/000 is not in the log's store: pruned, or lost".to_owned())
    );
}

/// What [`Reader::entries`] hands out is what hashed to the leaves: a
/// bundle changed under the head, or one whose leaf tile is gone, is
/// refused, never read.
#[test]
fn the_entries_handed_out_are_the_ones_the_head_signs() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 300)), None)
        .expect("appended");
    drop(log);
    let full = root.join("tile/entries/000");
    let bytes = std::fs::read(&full).expect("a bundle");
    let mut changed = bytes.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    std::fs::write(&full, &changed).expect("changed");
    let log = opened(&root);
    assert!(matches!(
        log.reader().entries(0),
        Err(Error::Mismatch { key }) if key == "tile/entries/000"
    ));
    drop(log);
    std::fs::write(&full, &bytes).expect("as it was");
    std::fs::remove_file(root.join("tile/0/000")).expect("its leaves gone");
    let log = opened(&root);
    // Asked for or not, a leaf tile gone above any minimum is lost.
    for from in [0, 256] {
        assert!(matches!(
            log.reader().entries(from),
            Err(Error::Absent { key }) if key == "tile/0/000"
        ));
    }
}

#[test]
fn a_checkpoint_records_the_count_its_anchor_is_asked_for_and_keeps_it_between() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    assert_eq!(log.reader().checkpoint().anchored, None);
    assert_eq!(log.asked(Some(Reading::Undefined)), Asked::Nothing);
    // The TPM holds no counter: the log asks for the begin.
    log.append(&[b"one"], Some(Reading::Undefined))
        .expect("appended");
    assert_eq!(log.reader().checkpoint().anchored, Some(BEGUN));
    assert_eq!(log.asked(Some(Reading::Undefined)), Asked::Begin);
    assert!(!log.reader().behind(Reading::Begun(40)));
    // Appends that do not anchor keep the count; one that does asks for
    // the count above the counter's.
    log.append(&[b"two"], None).expect("appended");
    assert_eq!(log.reader().checkpoint().anchored, Some(BEGUN));
    log.append(&[b"three"], Some(Reading::Begun(40)))
        .expect("appended");
    assert_eq!(log.reader().checkpoint().anchored, Some(41));
    assert_eq!(log.asked(Some(Reading::Begun(40))), Asked::Raise(41));
    assert!(!log.reader().behind(Reading::Counted(41)));
    // A counter that counted past what the log asked: a log put back.
    assert!(log.reader().behind(Reading::Counted(43)));
    assert!(log.reader().behind(Reading::Undefined));
    drop(log);
    assert_eq!(opened(&root).reader().checkpoint().anchored, Some(41));
}

#[test]
fn writers_among_each_other_append_in_turn_and_a_writer_outside_them_is_refused() {
    // Verifies: decision 0307 (one engine, one verifier) as a log of several
    // writers takes it: a person's devices appending to one collection.
    // Class: C. Technique: state transition over three openings (oracle:
    // the heads' signers and the entries read back in order).
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let key = |seed| Verifier::of(&common::signer_of(seed)).expect("a verifier");
    let joined = |seed: u8, others: &[Verifier]| {
        Log::among(
            Directory::open(&root).expect("a store"),
            common::signer_of(seed),
            ORIGIN,
            others,
        )
    };
    joined(7, &[key(8)])
        .expect("begun")
        .append(&[b"by seven"], None)
        .expect("appended");
    joined(8, &[key(7)])
        .expect("held to seven's head")
        .append(&[b"by eight"], None)
        .expect("appended");
    joined(7, &[key(8)])
        .expect("held to eight's head")
        .append(&[b"by seven again"], None)
        .expect("appended");
    let reader = Reader::open(
        Directory::read_only(&root).expect("a store"),
        ORIGIN,
        &[key(7), key(8)],
    )
    .expect("held to either");
    assert_eq!(
        reader.entries(0).expect("read"),
        [&b"by seven"[..], b"by eight", b"by seven again"]
    );
    // A writer that does not hold the key of the last one opens nothing; a
    // writer whose key the readers do not hold is refused by them.
    let refused = joined(8, &[key(9)]).expect_err("seven's head is no key it holds");
    assert!(
        matches!(refused, Error::Head(checkpoint::Error::Untrusted)),
        "{}",
        atomos_error::said(&refused)
    );
    joined(9, &[key(7), key(8)])
        .expect("held to seven's head")
        .append(&[b"by nine"], None)
        .expect("appended");
    let refused = Reader::open(
        Directory::read_only(&root).expect("a store"),
        ORIGIN,
        &[key(7), key(8)],
    )
    .expect_err("nine is none of theirs");
    assert!(matches!(refused, Error::Head(checkpoint::Error::Untrusted)));
}

#[test]
fn a_head_that_is_not_the_signer_s_checkpoint_of_the_log_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    opened(&root).append(&[b"one"], None).expect("appended");
    // Another key, another origin, no text at all.
    let refused = Log::open(
        Directory::open(&root).expect("a store"),
        common::signer_of(8),
        ORIGIN,
    )
    .expect_err("another key's log");
    assert!(
        matches!(refused, Error::Head(checkpoint::Error::Untrusted)),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = Log::open(
        Directory::open(&root).expect("a store"),
        Composite::new(
            "example.com/other",
            &atomos_secret::Key::new(Box::new([7; 32])),
        )
        .expect("a key"),
        "example.com/other",
    )
    .expect_err("another log's head");
    assert!(matches!(refused, Error::Head(checkpoint::Error::Untrusted)));
    let store = Directory::open(&root).expect("a store");
    let head = store.head().expect("read").expect("a head");
    assert_eq!(
        store.swap(Some(&head), &[0xff, 0xfe]).expect("swapped"),
        Swapped::Moved
    );
    assert!(matches!(
        Log::open(store, common::signer(), ORIGIN),
        Err(Error::Text)
    ));
    assert!(matches!(
        Log::open(
            Directory::open(&directory.path().join("other")).expect("a store"),
            common::signer(),
            "an origin"
        ),
        Err(Error::Origin { origin }) if origin == "an origin"
    ));
}

#[test]
fn a_tile_or_bundle_changed_under_the_head_is_found_by_its_verification() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 300)), None)
        .expect("appended");
    drop(log);
    // An entry rewritten, its length kept.
    let bundle = root.join("tile/entries/000");
    let mut bytes = std::fs::read(&bundle).expect("the bundle");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&bundle, &bytes).expect("rewritten");
    let log = opened(&root);
    assert!(
        matches!(log.reader().verify(), Err(Error::Mismatch { key }) if key == "tile/entries/000")
    );
    bytes[last] ^= 1;
    std::fs::write(&bundle, &bytes).expect("put back");
    assert!(log.reader().verify().is_ok());
    // A leaf's hash rewritten under its bundle and the tile above.
    let leaves = root.join("tile/0/000");
    let mut hashes = std::fs::read(&leaves).expect("the leaf tile");
    hashes[0] ^= 1;
    std::fs::write(&leaves, &hashes).expect("rewritten");
    assert!(
        matches!(log.reader().verify(), Err(Error::Mismatch { key }) if key == "tile/entries/000")
    );
    // The bundle rewritten to match: the tile above holds the old hash.
    let rewritten: Vec<Vec<u8>> = {
        let mut changed = entries(0, 256);
        changed[0] = b"another".to_vec();
        changed
    };
    let mut bundle_bytes = Vec::new();
    atomos_ledger::bundle::write(&mut bundle_bytes, &borrowed(&rewritten)).expect("a bundle");
    let mut leaf_bytes = Vec::new();
    for entry in &rewritten {
        leaf_bytes.extend_from_slice(&hash::leaf(entry));
    }
    std::fs::write(&bundle, &bundle_bytes).expect("rewritten");
    std::fs::write(&leaves, &leaf_bytes).expect("rewritten");
    assert!(matches!(log.reader().verify(), Err(Error::Mismatch { key }) if key == "tile/0/000"));
    // A tile cut short, a bundle cut, a bundle gone beside its leaves.
    std::fs::write(&leaves, &leaf_bytes[..64]).expect("cut");
    assert!(matches!(
        log.reader().verify(),
        Err(Error::Width {
            found: 2,
            expected: 256,
            ..
        })
    ));
    std::fs::write(&leaves, [0; 31]).expect("cut");
    assert!(matches!(log.reader().verify(), Err(Error::Tile { .. })));
    std::fs::write(&leaves, &leaf_bytes).expect("put back");
    std::fs::write(&bundle, [0, 9]).expect("cut");
    assert!(matches!(log.reader().verify(), Err(Error::Bundle { .. })));
    std::fs::write(&bundle, [0, 0]).expect("one empty entry");
    assert!(matches!(
        log.reader().verify(),
        Err(Error::Width { found: 1, .. })
    ));
    std::fs::remove_file(&bundle).expect("removed");
    assert!(
        matches!(log.reader().verify(), Err(Error::Absent { key }) if key == "tile/entries/000")
    );
    std::fs::write(&bundle, &bundle_bytes).expect("put back");
    std::fs::remove_file(&leaves).expect("removed");
    assert!(matches!(log.reader().verify(), Err(Error::Absent { key }) if key == "tile/0/000"));
    // A tile above rewritten whole: the tile below no longer hashes to it.
    std::fs::write(&leaves, &leaf_bytes).expect("put back");
    std::fs::write(root.join("tile/1/000.p/1"), hash::leaf(b"x")).expect("rewritten");
    assert!(matches!(log.reader().verify(), Err(Error::Mismatch { key }) if key == "tile/0/000"));
}

/// The log in `root` with its head replaced by `forged`'s note, signed by
/// the tests' signer.
fn forge(root: &Path, forged: &Checkpoint) {
    let store = Directory::open(root).expect("a store");
    let head = store.head().expect("read").expect("a head");
    let note = forged.signed(&mut common::signer()).expect("signed");
    assert_eq!(
        store.swap(Some(&head), note.as_bytes()).expect("swapped"),
        Swapped::Moved
    );
}

#[test]
fn a_head_whose_root_its_tiles_do_not_make_is_found_and_never_appended_to() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 300)), None)
        .expect("appended");
    let mut forged = log.reader().checkpoint().clone();
    drop(log);
    // The signer's own key over a root no tile makes.
    forged.root = hash::leaf(b"another tree");
    forge(&root, &forged);
    let mut log = opened(&root);
    assert!(matches!(log.reader().verify(), Err(Error::Mismatch { key }) if key == "checkpoint"));
    assert!(matches!(
        log.append(&[b"more"], None),
        Err(Error::Mismatch { key }) if key == "checkpoint"
    ));
    assert_eq!(log.reader().checkpoint(), &forged);
}

#[test]
fn a_partial_tile_or_bundle_changed_under_the_head_is_refused_before_an_append_signs_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 300)), None)
        .expect("appended");
    let head = log.reader().checkpoint().clone();
    // A bit of the partial leaf tile's last hash flipped: the head's root
    // is no longer the tiles'.
    let leaves = root.join("tile/0/001.p/44");
    let kept = std::fs::read(&leaves).expect("the partial tile");
    let mut flipped = kept.clone();
    flipped[43 * 32] ^= 1;
    std::fs::write(&leaves, &flipped).expect("rewritten");
    assert!(matches!(
        log.append(&[b"more"], None),
        Err(Error::Mismatch { key }) if key == "checkpoint"
    ));
    std::fs::write(&leaves, &kept).expect("put back");
    // The partial bundle's last entry changed, its length kept: the leaves
    // beside it are not its entries'.
    let bundle = root.join("tile/entries/001.p/44");
    let kept = std::fs::read(&bundle).expect("the partial bundle");
    let mut changed = kept.clone();
    *changed.last_mut().expect("an entry") ^= 1;
    std::fs::write(&bundle, &changed).expect("rewritten");
    assert!(matches!(
        log.append(&[b"more"], None),
        Err(Error::Mismatch { key }) if key == "tile/entries/001.p/44"
    ));
    std::fs::write(&bundle, &kept).expect("put back");
    assert_eq!(log.reader().checkpoint(), &head);
    // Nothing was written beyond the head.
    assert!(!root.join("tile/0/001.p/45").exists());
    log.append(&[b"more"], None).expect("appended");
    assert_eq!(log.reader().verify().expect("verified").entries, 301);
}

#[test]
fn a_writer_whose_head_another_moved_stops_before_it_writes() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 10)), None)
        .expect("appended");
    // Another writer's head -- here written past the lock -- is the store's.
    let other = log.reader().checkpoint().clone();
    let note = Checkpoint {
        anchored: Some(3),
        ..other
    }
    .signed(&mut common::signer())
    .expect("signed");
    std::fs::write(root.join("checkpoint"), &note).expect("written");
    assert!(matches!(log.append(&[b"more"], None), Err(Error::Moved)));
    assert!(!root.join("tile/0/000.p/11").exists());
    drop(log);
    // Reopened, the writer goes on from the store's head.
    let mut log = opened(&root);
    assert_eq!(log.reader().checkpoint().anchored, Some(3));
    log.append(&[b"more"], None).expect("appended");
    assert_eq!(log.reader().checkpoint().size, 11);
}

#[test]
fn a_range_gone_without_the_minimum_signed_is_lost_and_one_gone_above_it_too() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 1000)), None)
        .expect("appended");
    // The first two tiles' bundles and leaves taken away by hand: no
    // minimum signed, so they are lost -- however much of the start.
    for path in [
        "tile/entries/000",
        "tile/0/000",
        "tile/entries/001",
        "tile/0/001",
    ] {
        std::fs::remove_file(root.join(path)).expect("removed");
    }
    assert!(matches!(
        log.reader().verify(),
        Err(Error::Absent { key }) if key == "tile/entries/000"
    ));
    // Signed as pruned, they are pruned.
    let head = log.prune(512).expect("pruned").clone();
    assert_eq!(head.pruned, Some(512));
    assert_eq!(
        log.reader().verify().expect("verified"),
        Verified {
            entries: 488,
            pruned: 512
        }
    );
    // A bundle, then a leaf tile, gone above the minimum: lost.
    let bundle = root.join("tile/entries/002");
    let kept = std::fs::read(&bundle).expect("the bundle");
    std::fs::remove_file(&bundle).expect("removed");
    assert!(matches!(
        log.reader().verify(),
        Err(Error::Absent { key }) if key == "tile/entries/002"
    ));
    std::fs::write(&bundle, &kept).expect("put back");
    std::fs::remove_file(root.join("tile/0/002")).expect("removed");
    assert!(matches!(
        log.reader().verify(),
        Err(Error::Absent { key }) if key == "tile/0/002"
    ));
    // A lower minimum changes nothing: what is pruned stays pruned.
    assert_eq!(log.prune(10).expect("pruned").pruned, Some(512));
}

#[test]
fn a_power_cut_anywhere_in_a_prune_leaves_the_range_pruned_or_whole_never_lost() {
    let (mut before, mut after) = (0, 0);
    for steps in 0.. {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("log");
        opened(&root)
            .append(&borrowed(&marked(0, 600)), None)
            .expect("appended");
        let left = Rc::new(Cell::new(usize::MAX));
        let mut log = Log::open(
            Cut {
                store: Directory::open(&root).expect("a store"),
                left: Rc::clone(&left),
            },
            common::signer(),
            ORIGIN,
        )
        .expect("a log");
        left.set(steps);
        let pruned = log.prune(520).is_ok();
        drop(log);
        let mut log = opened(&root);
        let verified = log.reader().verify().expect("verified");
        assert_eq!(verified.entries + verified.pruned, 600, "{steps} steps");
        if log.reader().checkpoint().pruned.is_none() {
            before += 1;
            assert_eq!(verified.pruned, 0);
        } else {
            after += 1;
        }
        // The prune run again ends the work -- run again where it ended,
        // too: nothing left to do.
        log.prune(520).expect("pruned");
        assert_eq!(
            log.reader().verify().expect("verified"),
            Verified {
                entries: 88,
                pruned: 512
            }
        );
        // No byte of an entry of the two tiles below the minimum is left
        // in the directory; the entries above it are.
        let kept = held(&root);
        for entry in marked(0, 512) {
            assert!(!holds(&kept, &entry), "{steps} steps");
        }
        assert!(holds(&kept, &marked(599, 1)[0]));
        if pruned {
            break;
        }
    }
    // Cut before the minimum was signed, at each of the twelve store
    // operations that take the two tiles' bundles and leaves away with
    // their partial forms, and none.
    assert_eq!((before, after), (1, 13));
}

#[test]
fn an_entry_changed_under_the_head_is_refused_by_its_proof() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 300)), None)
        .expect("appended");
    // The last entry's last byte flipped, its length kept.
    let bundle = root.join("tile/entries/001.p/44");
    let mut bytes = std::fs::read(&bundle).expect("the bundle");
    *bytes.last_mut().expect("an entry") ^= 1;
    std::fs::write(&bundle, &bytes).expect("rewritten");
    assert!(matches!(
        log.reader().entry(299),
        Err(Error::Mismatch { key }) if key == "tile/entries/001.p/44"
    ));
    assert_eq!(
        log.reader().entry(298).expect("an entry"),
        entries(298, 1).remove(0)
    );
    // The partial bundle gone, and no full one to read it from: lost.
    std::fs::remove_file(&bundle).expect("removed");
    assert!(matches!(
        log.reader().entry(298),
        Err(Error::Absent { key }) if key == "tile/entries/001.p/44"
    ));
}

#[test]
fn a_reader_holding_an_older_head_reads_a_tile_its_writer_filled_since_as_a_prefix() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 250)), None)
        .expect("appended");
    let verifier = Verifier::of(&common::signer()).expect("a verifier");
    let reader = Reader::open(
        Directory::read_only(&root).expect("opened to read"),
        ORIGIN,
        std::slice::from_ref(&verifier),
    )
    .expect("a reader");
    let old = reader.checkpoint().clone();
    // The writer fills the first tile: its partial forms are taken away.
    log.append(&borrowed(&entries(250, 20)), None)
        .expect("appended");
    assert!(!root.join("tile/entries/000.p").exists());
    assert!(!root.join("tile/0/000.p").exists());
    assert_eq!(reader.checkpoint(), &old);
    assert_eq!(
        reader.entry(249).expect("an entry"),
        entries(249, 1).remove(0)
    );
    assert_eq!(reader.root(250).expect("a root"), old.root);
    assert_eq!(
        reader.verify().expect("verified"),
        Verified {
            entries: 250,
            pruned: 0
        }
    );
    // A full tile cut short is no prefix of the width the head names.
    std::fs::write(root.join("tile/0/000"), [0; 64]).expect("cut");
    assert!(matches!(
        reader.verify(),
        Err(Error::Width {
            found: 2,
            expected: 250,
            ..
        })
    ));
}

/// The names in the directory `path`, sorted.
fn named(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    names.sort();
    names
}

/// A store that, the first time `key` is read, lets `writer` run before it
/// reads it: a writer beside a reader, between the reader's listing and
/// its read.
struct Racing<S: Store> {
    store: S,
    key: String,
    writer: std::cell::RefCell<Option<Box<dyn FnOnce()>>>,
}

impl<S: Store> Racing<S> {
    /// The writer run, once, where the store is asked for `key` -- read or
    /// listed -- before it answers.
    fn raced(&self, key: &str) {
        if key == self.key
            && let Some(writer) = self.writer.borrow_mut().take()
        {
            writer();
        }
    }
}

impl<S: Store> Store for Racing<S> {
    fn read(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        self.raced(key);
        self.store.read(key)
    }

    fn create(&self, key: &str, bytes: &[u8]) -> io::Result<Created> {
        self.store.create(key, bytes)
    }

    fn remove(&self, key: &str) -> io::Result<()> {
        self.store.remove(key)
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.raced(prefix);
        self.store.list(prefix)
    }

    fn head(&self) -> io::Result<Option<Vec<u8>>> {
        self.store.head()
    }

    fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> io::Result<Swapped> {
        self.store.swap(expected, head)
    }
}

/// Verifies: REQ-UPDATE-101. Technique: state transition, and a store that
/// lets a writer run inside a reader's read. Oracle: the entries and roots the
/// older head signs.
///
/// Decision 0307, amended 2026-12-25 (brakeledger) -- an append keeps one
/// partial form of a tile it leaves partial, taking away every narrower one
/// once its head is in place, and an opening takes away what a cut between the
/// swap and that tidy left; a reader holding an older head reads the form it
/// names from a wider one, as its prefix -- also where the writer widens or
/// fills the tile between the reader's listing and its read.
#[test]
fn a_tile_keeps_one_partial_form_and_a_reader_of_an_older_head_reads_a_wider_one() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 10)), None)
        .expect("appended");
    let verifier = Verifier::of(&common::signer()).expect("a verifier");
    let reader = Reader::open(
        Directory::read_only(&root).expect("opened to read"),
        ORIGIN,
        std::slice::from_ref(&verifier),
    )
    .expect("a reader");
    let old = reader.checkpoint().clone();
    let aside = directory.path().join("aside");
    std::fs::create_dir_all(aside.join("entries")).expect("made");
    std::fs::create_dir_all(aside.join("0")).expect("made");
    std::fs::copy(root.join("tile/entries/000.p/10"), aside.join("entries/10")).expect("kept");
    std::fs::copy(root.join("tile/0/000.p/10"), aside.join("0/10")).expect("kept");
    // A pass of five more: one form of each partial tile, the widest.
    log.append(&borrowed(&entries(10, 5)), None)
        .expect("appended");
    assert_eq!(named(&root.join("tile/entries/000.p")), ["15"]);
    assert_eq!(named(&root.join("tile/0/000.p")), ["15"]);
    // The reader of the older head reads it from the wider form.
    assert_eq!(reader.checkpoint(), &old);
    assert_eq!(reader.entry(9).expect("an entry"), entries(9, 1).remove(0));
    assert_eq!(reader.root(10).expect("a root"), old.root);
    assert_eq!(
        reader.verify().expect("verified"),
        Verified {
            entries: 10,
            pruned: 0
        }
    );
    // What a cut between the swap and the tidy left: taken away by the
    // next opening, the head's form kept.
    drop(log);
    std::fs::copy(aside.join("entries/10"), root.join("tile/entries/000.p/10")).expect("left");
    std::fs::copy(aside.join("0/10"), root.join("tile/0/000.p/10")).expect("left");
    let log = opened(&root);
    assert_eq!(named(&root.join("tile/entries/000.p")), ["15"]);
    assert_eq!(named(&root.join("tile/0/000.p")), ["15"]);
    drop(log);
    // A reader of the head of fifteen, the writer gone on to twenty: the
    // reader lists the form of twenty, and the writer, between that and
    // the reader's read of it, goes on to twenty-five -- the reader looks
    // again, and reads the widest.
    let racing = |key: &str, more: u64| {
        let writer_root = root.clone();
        Reader::open(
            Racing {
                store: Directory::read_only(&root).expect("opened to read"),
                key: key.to_owned(),
                writer: std::cell::RefCell::new(Some(Box::new(move || {
                    let mut log = opened(&writer_root);
                    let from = log.reader().checkpoint().size;
                    log.append(&borrowed(&entries(from, more)), None)
                        .expect("appended");
                }))),
            },
            ORIGIN,
            std::slice::from_ref(&verifier),
        )
        .expect("a reader")
    };
    let appended = |more: u64| {
        let mut log = opened(&root);
        let from = log.reader().checkpoint().size;
        log.append(&borrowed(&entries(from, more)), None)
            .expect("appended");
    };
    let widened = racing("tile/entries/000.p/20", 5);
    assert_eq!(widened.checkpoint().size, 15);
    appended(5);
    assert_eq!(
        widened.entry(14).expect("an entry"),
        entries(14, 1).remove(0)
    );
    assert_eq!(named(&root.join("tile/entries/000.p")), ["25"]);
    // The same, the writer filling the tile meanwhile: the full tile read.
    let filled = racing("tile/entries/000.p/30", 226);
    assert_eq!(filled.checkpoint().size, 25);
    appended(5);
    assert_eq!(
        filled.entry(24).expect("an entry"),
        entries(24, 1).remove(0)
    );
    assert!(!root.join("tile/entries/000.p").exists());
    assert!(root.join("tile/entries/000").exists());
}

/// Verifies: REQ-UPDATE-101. Technique: state transition, and a store that
/// lets a writer run inside a reader's listing. Oracle: the entries the
/// older head signs.
///
/// Decision 0307, amended 2026-12-25 (brakeledger) -- a reader of the head
/// of ten, the writer gone on to fifteen, finds neither its form nor the
/// full tile, and the writer fills the tile before the reader lists the
/// forms: none listed, the full tile read.
#[test]
fn a_reader_whose_tile_fills_before_it_lists_the_forms_reads_the_full_tile() {
    let directory = tempfile::tempdir().expect("a directory");
    let verifier = Verifier::of(&common::signer()).expect("a verifier");
    let root = directory.path().join("filled");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 10)), None)
        .expect("appended");
    let writer_root = root.clone();
    let filled = Reader::open(
        Racing {
            store: Directory::read_only(&root).expect("opened to read"),
            key: "tile/entries/000.p".to_owned(),
            writer: std::cell::RefCell::new(Some(Box::new(move || {
                let mut log = opened(&writer_root);
                log.append(&borrowed(&entries(15, 241)), None)
                    .expect("appended");
            }))),
        },
        ORIGIN,
        std::slice::from_ref(&verifier),
    )
    .expect("a reader");
    log.append(&borrowed(&entries(10, 5)), None)
        .expect("appended");
    drop(log);
    assert_eq!(named(&root.join("tile/entries/000.p")), ["15"]);
    assert_eq!(filled.checkpoint().size, 10);
    assert_eq!(filled.entries(0).expect("its entries"), entries(0, 10));
    assert!(!root.join("tile/entries/000.p").exists());
    assert!(root.join("tile/entries/000").exists());
}

#[test]
fn a_log_behind_its_counter_takes_no_append_until_its_writer_begins_it_anew() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    // A new log under a counter that counted already: behind.
    let refused = log
        .append(&[b"one"], Some(Reading::Counted(7)))
        .expect_err("behind");
    assert!(matches!(refused, Error::Behind(_)));
    assert!(atomos_error::said(&refused).contains("begins it anew"));
    assert_eq!(log.reader().checkpoint().size, 0);
    // Begun anew only with an entry that says why: nothing changes.
    let refused = log
        .begin_anew(&[], Reading::Counted(7))
        .expect_err("no cause");
    assert!(matches!(refused, Error::Cause), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        "a log is begun anew only with an entry that says why"
    );
    assert_eq!(log.reader().checkpoint().size, 0);
    let head = log
        .begin_anew(
            &[
                b"the counter counted before the log",
                b"and what came after",
            ],
            Reading::Counted(7),
        )
        .expect("begun anew")
        .clone();
    assert_eq!((head.size, head.anchored), (2, Some(8)));
    assert_eq!(
        log.reader().entry(0).expect("the cause"),
        b"the counter counted before the log"
    );
    assert_eq!(
        log.reader().entries(0).expect("both"),
        [
            b"the counter counted before the log".to_vec(),
            b"and what came after".to_vec()
        ]
    );
    let anchored = log
        .append(&[b"two"], Some(Reading::Counted(8)))
        .expect("appended")
        .clone();
    assert_eq!(anchored.anchored, Some(9));
    drop(log);
    // A copy anchored 8 put back under a counter at 8, then at 9: the
    // first is the count's own, the second behind.
    forge(&root, &head);
    let mut log = opened(&root);
    log.append(&[b"three"], Some(Reading::Counted(8)))
        .expect("not behind");
    drop(log);
    forge(&root, &head);
    let mut log = opened(&root);
    assert!(matches!(
        log.append(&[b"three"], Some(Reading::Counted(9))),
        Err(Error::Behind(_))
    ));
    assert_eq!(log.reader().checkpoint(), &head);
}

#[test]
fn a_reader_opens_a_log_its_writer_holds_with_the_verifier_key_alone() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 300)), None)
        .expect("appended");
    let verifier = Verifier::of(&common::signer()).expect("a verifier");
    // While the writer holds the store.
    let reader = Reader::open(
        Directory::read_only(&root).expect("opened to read"),
        ORIGIN,
        std::slice::from_ref(&verifier),
    )
    .expect("a reader");
    assert_eq!(reader.checkpoint(), log.reader().checkpoint());
    assert_eq!(reader.note(), log.reader().note());
    assert_eq!(
        reader.entry(299).expect("an entry"),
        entries(299, 1).remove(0)
    );
    assert_eq!(
        reader.verify().expect("verified"),
        Verified {
            entries: 300,
            pruned: 0
        }
    );
    // Another log's origin under the same key, a store with no head, an
    // origin that names no log.
    let refused = Reader::open(
        Directory::read_only(&root).expect("opened to read"),
        "example.com/other",
        std::slice::from_ref(&verifier),
    )
    .expect_err("another log's");
    assert!(
        matches!(&refused, Error::Head(checkpoint::Error::Origin { found, expected })
            if found == ORIGIN && expected == "example.com/other"),
        "{}",
        atomos_error::said(&refused)
    );
    let empty = directory.path().join("empty");
    std::fs::create_dir(&empty).expect("a directory");
    assert!(matches!(
        Reader::open(
            Directory::read_only(&empty).expect("opened to read"),
            ORIGIN,
            std::slice::from_ref(&verifier),
        ),
        Err(Error::Absent { key }) if key == "checkpoint"
    ));
    assert!(matches!(
        Reader::open(
            Directory::read_only(&root).expect("opened to read"),
            "an origin",
            std::slice::from_ref(&verifier),
        ),
        Err(Error::Origin { origin }) if origin == "an origin"
    ));
}

#[test]
fn a_checkpoint_changed_under_its_signature_is_forged() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 3)), None)
        .expect("appended");
    let note = log.reader().note().to_owned();
    drop(log);
    // The size raised, the signature kept.
    let changed = note.replacen("\n3\n", "\n4\n", 1);
    assert_ne!(changed, note);
    let store = Directory::open(&root).expect("a store");
    assert_eq!(
        store
            .swap(Some(note.as_bytes()), changed.as_bytes())
            .expect("swapped"),
        Swapped::Moved
    );
    let refused = Log::open(store, common::signer(), ORIGIN).expect_err("forged");
    assert!(
        matches!(&refused, Error::Head(checkpoint::Error::Forged { name }) if name == ORIGIN),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn what_lies_beyond_the_log_or_a_bundle_is_refused_with_what_was_asked() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut log = opened(&directory.path().join("log"));
    log.append(&borrowed(&entries(0, 3)), None)
        .expect("appended");
    assert!(matches!(
        log.reader().entry(3),
        Err(Error::Beyond { asked: 3, size: 3 })
    ));
    assert!(matches!(
        log.reader().root(4),
        Err(Error::Beyond { asked: 4, size: 3 })
    ));
    assert!(matches!(
        log.reader().inclusion(0, 4),
        Err(Error::Beyond { .. })
    ));
    assert!(matches!(log.reader().inclusion(3, 3), Err(Error::Proof(_))));
    assert!(matches!(
        log.reader().consistency(1, 4),
        Err(Error::Beyond { .. })
    ));
    assert!(matches!(
        log.reader().consistency(3, 2),
        Err(Error::Proof(_))
    ));
    let refused = log
        .append(&vec![&b""[..]; MOST + 1], None)
        .expect_err("too many");
    assert!(matches!(refused, Error::Batch { entries } if entries == MOST + 1));
    assert_eq!(
        refused.to_string(),
        "an append of 256001 entries is more than the 256000 one append takes"
    );
    let oversized = vec![0; 65_536];
    let refused = log
        .append(&[b"short", &oversized], None)
        .expect_err("too long");
    assert!(matches!(refused, Error::Entry(_)));
    assert!(atomos_error::said(&refused).contains("longer than the 65535"));
    assert_eq!(log.reader().checkpoint().size, 3);
    // An append of nothing signs the same tree anew.
    let before = log.reader().checkpoint().clone();
    assert_eq!(log.append(&[], None).expect("signed"), &before);
}

/// A signer that refuses, its key the tests' signer's.
#[derive(Debug)]
struct Refusing(Composite);

impl Signer for Refusing {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn key(&self) -> Vec<u8> {
        self.0.key()
    }

    fn sign(&mut self, _namespace: Namespace, _text: &[u8]) -> Result<Vec<u8>, Refused> {
        Err(Refused::Unreached(io::Error::other("the TPM is gone")))
    }
}

/// A store whose head another writer moves first, where every key
/// collides, or which lists nothing.
#[derive(Debug)]
struct Contended<S: Store> {
    store: S,
    stale: bool,
    colliding: bool,
    unlisted: Rc<Cell<bool>>,
}

impl<S: Store> Store for Contended<S> {
    fn read(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        self.store.read(key)
    }

    fn create(&self, key: &str, bytes: &[u8]) -> io::Result<Created> {
        if self.colliding {
            return Ok(Created::Collided(Vec::new()));
        }
        self.store.create(key, bytes)
    }

    fn remove(&self, key: &str) -> io::Result<()> {
        self.store.remove(key)
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        if self.unlisted.get() {
            return Err(io::Error::other("the listing failed"));
        }
        self.store.list(prefix)
    }

    fn head(&self) -> io::Result<Option<Vec<u8>>> {
        self.store.head()
    }

    fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> io::Result<Swapped> {
        if self.stale {
            return Ok(Swapped::Stale(None));
        }
        self.store.swap(expected, head)
    }
}

#[test]
fn a_writer_whose_head_moved_or_whose_signer_refuses_changes_nothing() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let contended = |stale, colliding| Contended {
        store: Directory::open(&root).expect("a store"),
        stale,
        colliding,
        unlisted: Rc::default(),
    };
    // Another writer began the log first.
    assert!(matches!(
        Log::open(contended(true, false), common::signer(), ORIGIN),
        Err(Error::Moved)
    ));
    let refused = Log::open(
        Directory::open(&root).expect("a store"),
        Refusing(common::signer()),
        ORIGIN,
    )
    .expect_err("refused");
    assert!(matches!(refused, Error::Signed(_)));
    assert!(atomos_error::said(&refused).contains("the TPM is gone"));
    opened(&root).append(&[b"one"], None).expect("appended");
    // Another writer appended meanwhile; a key taken whatever is done.
    let mut log = Log::open(contended(true, false), common::signer(), ORIGIN).expect("a log");
    assert!(matches!(log.append(&[b"two"], None), Err(Error::Moved)));
    drop(log);
    let mut log = Log::open(contended(false, true), common::signer(), ORIGIN).expect("a log");
    assert!(matches!(log.append(&[b"two"], None), Err(Error::Moved)));
    drop(log);
    let mut log = Log::open(
        Directory::open(&root).expect("a store"),
        Refusing(common::signer()),
        ORIGIN,
    )
    .expect("a log, its head the signer's key's");
    assert!(matches!(log.append(&[b"two"], None), Err(Error::Signed(_))));
    drop(log);
    assert_eq!(opened(&root).reader().checkpoint().size, 1);
}

#[test]
fn an_append_whose_tidying_fails_has_moved_the_head_and_says_so() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    opened(&root)
        .append(&borrowed(&entries(0, 250)), None)
        .expect("appended");
    let unlisted = Rc::new(Cell::new(true));
    let contended = || Contended {
        store: Directory::open(&root).expect("a store"),
        stale: false,
        colliding: false,
        unlisted: Rc::clone(&unlisted),
    };
    // Its opening lists the open tile's partial forms: a listing that
    // fails fails it.
    assert!(matches!(
        Log::open(contended(), common::signer(), ORIGIN),
        Err(Error::Store(_))
    ));
    unlisted.set(false);
    let mut log = Log::open(contended(), common::signer(), ORIGIN).expect("a log");
    unlisted.set(true);
    // The first tile filled: its partial forms are to be taken away.
    let refused = log
        .append(&borrowed(&entries(250, 10)), None)
        .expect_err("untidied");
    assert!(matches!(refused, Error::Untidied(_)));
    assert!(atomos_error::said(&refused).contains("the listing failed"));
    assert_eq!(log.reader().checkpoint().size, 260);
    // The writer ends its tidy before it appends or prunes again.
    for refused in [
        log.append(&[b"more"], None).map(|_| ()),
        log.prune(0).map(|_| ()),
    ] {
        assert!(matches!(refused, Err(Error::Store(_))));
    }
    assert_eq!(log.reader().checkpoint().size, 260);
    assert!(root.join("tile/0/000.p/250").exists());
    drop(log);
    // Its next opening finds and takes away what was left.
    let log = opened(&root);
    assert_eq!(log.reader().checkpoint().size, 260);
    for partials in ["tile/0/000.p", "tile/entries/000.p"] {
        assert!(!root.join(partials).exists(), "{partials}");
    }
    assert_eq!(log.reader().verify().expect("verified").entries, 260);
}

#[test]
fn a_power_cut_anywhere_in_an_append_leaves_no_byte_of_what_a_later_prune_takes_away() {
    let (mut before, mut after, mut left_behind) = (0, 0, 0);
    for steps in 0.. {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("log");
        opened(&root)
            .append(&borrowed(&marked(0, 250)), None)
            .expect("appended");
        let left = Rc::new(Cell::new(usize::MAX));
        let mut log = Log::open(
            Cut {
                store: Directory::open(&root).expect("a store"),
                left: Rc::clone(&left),
            },
            common::signer(),
            ORIGIN,
        )
        .expect("a log");
        left.set(steps);
        // Across the first tile's end: its full forms, and the partial
        // forms before them to take away.
        let appended = log.append(&borrowed(&marked(250, 20)), None).is_ok();
        drop(log);
        let partials_left = root.join("tile/entries/000.p").exists();
        // A file staged and never linked, as a cut inside the store leaves
        // it: the store's opening takes it away.
        std::fs::write(
            root.join(format!("{}left", atomos_syscall_process::kept::ESP_STAGING)),
            &marked(0, 1)[0],
        )
        .expect("staged");
        let mut log = opened(&root);
        let size = log.reader().checkpoint().size;
        if size == 270 {
            after += 1;
            left_behind += u32::from(partials_left);
            // The opening took away what the cut left of the filled tile.
            for partials in ["tile/0/000.p", "tile/entries/000.p"] {
                assert!(!root.join(partials).exists(), "{steps} steps: {partials}");
            }
        } else {
            assert_eq!(size, 250, "{steps} steps");
            before += 1;
        }
        // Other entries up to 600, and the first two tiles pruned.
        log.append(&borrowed(&marked(1000 + size, 600 - size)), None)
            .expect("appended");
        log.prune(512).expect("pruned");
        let kept = held(&root);
        for entry in [marked(0, 270), marked(1000 + size, 512 - size)].concat() {
            assert!(
                !holds(&kept, &entry),
                "{steps} steps: {}",
                String::from_utf8_lossy(&entry)
            );
        }
        assert!(holds(&kept, &marked(1599, 1)[0]));
        assert_eq!(
            log.reader().verify().expect("verified"),
            Verified {
                entries: 88,
                pruned: 512
            }
        );
        if appended {
            break;
        }
    }
    // The cut fell before the swap, after it, and -- between the swap and
    // the tidy -- left the filled tile's partial forms behind.
    assert!(before >= 6, "{before} cuts before the swap");
    assert!(after >= 2, "{after} cuts after it");
    assert!(left_behind >= 1, "{left_behind} cuts between swap and tidy");
}

/// A store that writes an append's tiles one at a time, each by itself: the
/// directory's batch left aside, as the store wrote them before it had one.
#[derive(Debug)]
struct OneByOne(Directory);

impl Store for OneByOne {
    fn read(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        self.0.read(key)
    }

    fn create(&self, key: &str, bytes: &[u8]) -> io::Result<Created> {
        self.0.create(key, bytes)
    }

    fn remove(&self, key: &str) -> io::Result<()> {
        self.0.remove(key)
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.0.list(prefix)
    }

    fn head(&self) -> io::Result<Option<Vec<u8>>> {
        self.0.head()
    }

    fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> io::Result<Swapped> {
        self.0.swap(expected, head)
    }
}

/// The syncs of each append of `appends` -- counts of entries -- to a log
/// new in a directory of its own, its store `store` of the directory.
fn syncs_of<S: Store>(store: impl Fn(&Path) -> S, appends: &[u64]) -> Vec<usize> {
    use atomos_syscall_process::replacement::injected;
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let mut log = Log::open(store(&root), common::signer(), ORIGIN).expect("a log");
    let counted = injected::syncs_counted();
    let mut size = 0;
    appends
        .iter()
        .map(|count| {
            log.append(&borrowed(&marked(size, *count)), None)
                .expect("appended");
            size += count;
            counted.taken()
        })
        .collect()
}

/// Verifies: REQ-FILE-2. Technique: measurement of the syncs each append
/// makes, through the replacement's count of its thread's syncs -- an
/// append of one entry to a new log, one of 255 that fills its first tile,
/// one of 300 that grows the tree by a level -- with the tiles written as
/// one batch and one at a time. Oracle: specification (rule 52, a batch's
/// files batched): one `syncfs(2)` for an append's tiles in place of a
/// sync of each, the head swapped in by itself after them -- the figures
/// counted, each append's own, so that a sync more or less is seen.
#[test]
fn an_append_s_tiles_are_synced_as_one_batch_before_its_head_alone() {
    let appends = [1, 255, 300];
    let batched = syncs_of(|root| Directory::open(root).expect("a store"), &appends);
    let alone = syncs_of(
        |root| OneByOne(Directory::open(root).expect("a store")),
        &appends,
    );
    assert_eq!(
        (batched, alone),
        (vec![10, 12, 11], vec![11, 14, 15]),
        "syncs per append of 1, 255 and 300 entries: batched, one at a time"
    );
}

/// Verifies: REQ-FILE-1. Technique: fault injection -- a crash before each
/// step of each commit an append makes -- each of its batch's tiles, then
/// its head -- as on a file system with unnamed files and as on one
/// without, through the replacement's `fault-injection`. Oracle: the
/// invariant -- the log opens at the head before or the head after,
/// verified whole, and the next append mends what the cut left.
#[test]
fn a_crash_at_any_step_of_an_append_s_batch_leaves_the_old_head_or_the_new() {
    use atomos_syscall_process::replacement::{Step, injected};
    for (unnamed, step, passed) in [true, false]
        .into_iter()
        .flat_map(|unnamed| Step::ALL.into_iter().map(move |step| (unnamed, step)))
        .flat_map(|(unnamed, step)| (0..6).map(move |passed| (unnamed, step, passed)))
    {
        {
            let directory = tempfile::tempdir().expect("a directory");
            let root = directory.path().join("log");
            opened(&root)
                .append(&borrowed(&marked(0, 250)), None)
                .expect("appended");
            let mut log = opened(&root);
            let refused = (!unnamed).then(injected::unnamed_files_refused);
            let crash = injected::crash_after(step, passed);
            let cut = log.append(&borrowed(&marked(250, 20)), None).is_ok();
            drop((crash, refused));
            drop(log);
            let case = format!(
                "unnamed {unnamed}, a crash before {step:?} after {passed}, appended {cut}"
            );
            let mut log = opened(&root);
            let size = log.reader().checkpoint().size;
            assert!(size == 250 || size == 270, "{case}: {size}");
            // An append that said it was done is kept; one cut once its
            // head was named may be kept too, its directory unsynced.
            assert!(!cut || size == 270, "{case}");
            assert_eq!(
                log.reader().verify().expect("verified").entries,
                size,
                "{case}"
            );
            if size == 250 {
                log.append(&borrowed(&marked(250, 20)), None)
                    .expect("appended at the next start");
            }
            assert_eq!(
                log.reader().verify().expect("verified").entries,
                270,
                "{case}"
            );
        }
    }
}

/// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
/// specification.
///
/// A writer that knows a log was begun reopens it: where the store holds
/// no head, none is begun and the head is said absent; where it holds
/// one, the log is read as an opening reads it and written on; a head of
/// another key is refused as an opening refuses it.
#[test]
fn a_reopening_begins_no_log_where_no_head_is_and_writes_on_where_one_is() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let refused = Log::reopen(
        Directory::open(&root).expect("a store"),
        common::signer(),
        ORIGIN,
    )
    .expect_err("no head");
    assert!(
        matches!(&refused, Error::Absent { key } if key == "checkpoint"),
        "{refused:?}"
    );
    assert_eq!(
        Directory::open(&root)
            .expect("a store")
            .head()
            .expect("read"),
        None
    );

    opened(&root).append(&[b"one"], None).expect("appended");
    let mut reopened = Log::reopen(
        Directory::open(&root).expect("a store"),
        common::signer(),
        ORIGIN,
    )
    .expect("reopened");
    assert_eq!(reopened.reader().checkpoint().size, 1);
    reopened.append(&[b"two"], None).expect("appended");
    assert_eq!(reopened.reader().checkpoint().size, 2);
    drop(reopened);
    assert!(matches!(
        Log::reopen(
            Directory::open(&root).expect("a store"),
            common::signer_of(8),
            ORIGIN,
        ),
        Err(Error::Head(checkpoint::Error::Untrusted))
    ));
}

/// Verifies: decision 0349, amended 2026-12-29 -- a reader without the keys
/// reads the log's head as the tree it names, and every entry it reads is
/// proven in that tree; a head that is no checkpoint's note is refused as
/// [`Reader::open`] refuses it. Technique: state transition. Oracle: the
/// entries appended and the head a keyed reader reads.
#[test]
fn a_reader_without_the_keys_reads_the_tree_the_head_names_and_nothing_else() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    assert!(matches!(
        Reader::unsigned(Directory::open(&root).expect("a store")),
        Err(Error::Absent { key }) if key == "checkpoint"
    ));
    let mut log = opened(&root);
    log.append(&borrowed(&entries(0, 3)), None)
        .expect("appended");
    let reader =
        Reader::unsigned(Directory::read_only(&root).expect("opened to read")).expect("a reader");
    assert_eq!(reader.checkpoint(), log.reader().checkpoint());
    assert_eq!(reader.note(), log.reader().note());
    // The writer's lock let go, as the store opened below takes it.
    drop(log);
    assert_eq!(reader.entry(2).expect("an entry"), entries(2, 1).remove(0));
    // A leaf changed under the head is still found without the keys.
    let bundle = root.join("tile/entries/000.p/3");
    let mut bytes = std::fs::read(&bundle).expect("the bundle");
    *bytes.last_mut().expect("an entry") ^= 1;
    std::fs::write(&bundle, &bytes).expect("rewritten");
    assert!(matches!(
        reader.entry(2),
        Err(Error::Mismatch { key }) if key == "tile/entries/000.p/3"
    ));
    let store = Directory::open(&root).expect("a store");
    let head = store.head().expect("read").expect("a head");
    assert_eq!(
        store.swap(Some(&head), b"no note\n").expect("swapped"),
        Swapped::Moved
    );
    drop(store);
    assert!(matches!(
        Reader::unsigned(Directory::read_only(&root).expect("opened to read")),
        Err(Error::Head(checkpoint::Error::Note(_)))
    ));
}

/// A proof that cannot be made says why, its cause beneath it: the sizes
/// take none, or a hash of the tree could not be read. Oracle: the words,
/// and the cause each holds.
#[test]
fn a_proof_not_made_says_why_with_its_cause_beneath() {
    let sizes: Made<io::Error> = Made::Proof(Unproven::Empty);
    assert_eq!(sizes.to_string(), "no proof of those sizes");
    assert_eq!(
        std::error::Error::source(&sizes).map(ToString::to_string),
        Some("a consistency proof from the empty tree proves nothing".to_owned())
    );
    let unread: Made<io::Error> = Made::Source(io::Error::other("the store is gone"));
    assert_eq!(unread.to_string(), "a hash of the tree could not be read");
    assert_eq!(
        std::error::Error::source(&unread).map(ToString::to_string),
        Some("the store is gone".to_owned())
    );
}
