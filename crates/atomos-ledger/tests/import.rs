// SPDX-License-Identifier: Apache-2.0

//! A log read whole from a directory anything may have written: a copy of
//! a log handed over, opened to read and held to its head (roadmap M18.6,
//! the import; `fuzz/targets/verify_ledger_log.rs` is its fuzz target, in
//! memory and over any bytes). The directory is a log the engine wrote,
//! then changed file by file.

mod common;

use std::cell::Cell;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_ledger::checkpoint::Checkpoint;
use atomos_ledger::hash;
use atomos_ledger::key::Verifier;
use atomos_ledger::log::{Error, Log, Reader, Verified};
use atomos_ledger::store::{Created, Directory, Store, Swapped};
use atomos_ledger::tile::{Level, Tile, WIDTH};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
use proptest::strategy::Strategy as _;

use common::ORIGIN;

/// Entry `number`, of a length of its own.
fn entry(number: u64) -> Vec<u8> {
    let mut entry = format!("entry {number} ").into_bytes();
    entry.resize(
        entry.len() + usize::try_from(number % 7).expect("small"),
        b'x',
    );
    entry
}

/// Every file below `root`, in the order of their paths: the log's head,
/// tiles and bundles, and the store's own.
fn files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// A change of one file of the copy.
#[derive(Debug, Clone)]
enum Change {
    /// The file, as a fraction of the files, given these bytes.
    Replaced(usize, Vec<u8>),
    /// A byte of it, as a fraction of its length, flipped by these bits.
    Flipped(usize, usize, u8),
    /// It taken away.
    Removed(usize),
}

/// Any change of a file.
fn change() -> impl proptest::strategy::Strategy<Value = Change> {
    proptest::prop_oneof![
        (
            0..64usize,
            proptest::collection::vec(proptest::num::u8::ANY, 0..80)
        )
            .prop_map(|(file, bytes)| Change::Replaced(file, bytes)),
        (0..64usize, 0..4096usize, 1..=255u8)
            .prop_map(|(file, at, by)| Change::Flipped(file, at, by)),
        (0..64usize).prop_map(Change::Removed),
    ]
}

/// `change` made to the log below `root`.
fn changed(root: &Path, change: &Change) {
    let files = files(root);
    let pick = |file: usize| &files[file % files.len()];
    match change {
        Change::Replaced(file, bytes) => std::fs::write(pick(*file), bytes).expect("written"),
        Change::Flipped(file, at, by) => {
            let path = pick(*file);
            let mut bytes = std::fs::read(path).expect("read");
            if !bytes.is_empty() {
                let at = at % bytes.len();
                bytes[at] ^= by;
                std::fs::write(path, bytes).expect("written");
            }
        }
        Change::Removed(file) => std::fs::remove_file(pick(*file)).expect("removed"),
    }
}

proptest! {
    // Each case writes a log of 300 entries in three appends, each
    // checkpoint signed by ML-DSA-87 and P-384 and its tiles synced: a
    // tenth of the tier's cases.
    #![proptest_config(atomos_testkit::properties::with_cases(
        (atomos_testkit::properties::configuration().cases / 10).max(8)
    ))]

    /// Verifies: REQ-OBSERVE-397, REQ-OBSERVE-131. Technique: property,
    /// fault-injection -- a log's copy, whole or pruned at its signed
    /// minimum, left as written or changed by up to four replaced, flipped
    /// or removed files, opened under its key. Oracle: specification --
    /// the head read is the one the key signed, every entry handed out is
    /// the one written, and `Reader::verify` holds the copy whole exactly
    /// where `Reader::entries` does.
    #[test]
    fn a_changed_copy_of_a_log_reads_as_the_entries_signed_or_not_at_all(
        pruned in proptest::bool::ANY,
        changes in proptest::collection::vec(change(), 0..=4),
        asked in 0..300u64,
    ) {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("log");
        let written: Vec<Vec<u8>> = (0..300).map(entry).collect();
        let head = {
            let mut log = Log::open(Directory::open(&root).expect("a store"), common::signer(), ORIGIN)
                .expect("a log");
            for batch in written.chunks(100) {
                let batch: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
                log.append(&batch, None).expect("appended");
            }
            if pruned {
                log.prune(260).expect("pruned");
            }
            log.reader().checkpoint().clone()
        };
        for change in &changes {
            changed(&root, change);
        }
        // A copy left as it was written reads whole: each step below holds.
        let untouched = changes.is_empty();
        let verifier = Verifier::of(&common::signer()).expect("a verifier");
        let store = Directory::read_only(&root);
        prop_assert!(!untouched || store.is_ok(), "{store:?}");
        let Ok(store) = store else {
            return Ok(());
        };
        let reader = Reader::open(store, ORIGIN, std::slice::from_ref(&verifier));
        prop_assert!(!untouched || reader.is_ok(), "{reader:?}");
        let Ok(reader) = reader else {
            return Ok(());
        };
        prop_assert_eq!(reader.checkpoint(), &head);
        let from = head.pruned.unwrap_or(0);
        let all = reader.entries(from);
        prop_assert!(!untouched || all.is_ok(), "{all:?}");
        if let Ok(all) = &all {
            prop_assert_eq!(all.as_slice(), &written[usize::try_from(from).expect("small")..]);
        }
        let verified = reader.verify();
        prop_assert_eq!(verified.is_ok(), all.is_ok());
        if untouched {
            // The tiles wholly below the minimum counted pruned, the rest
            // held to the head.
            let pruned = from / WIDTH * WIDTH;
            prop_assert_eq!(
                verified.ok(),
                Some(Verified {
                    entries: 300 - pruned,
                    pruned,
                })
            );
        }
        let asked = from.max(asked);
        let one = reader.entry(asked);
        prop_assert!(!untouched || one.is_ok(), "{one:?}");
        if let Ok(one) = one {
            prop_assert!(one == written[usize::try_from(asked).expect("small")], "entry {asked}");
        }
    }
}

/// Verifies: REQ-OBSERVE-129, REQ-OBSERVE-397. Technique: error guessing
/// -- a pruned log whose directories of bundles and of leaf tiles each hold
/// a stray file named as a group of indices is, where the reader lists
/// them. Oracle: specification -- a file below a tile's directory is no
/// tile and no group, and the log reads as its head signs it.
#[test]
fn a_stray_file_named_as_a_group_leaves_a_pruned_log_read_whole() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("log");
    let written: Vec<Vec<u8>> = (0..300).map(entry).collect();
    let mut log = Log::open(
        Directory::open(&root).expect("a store"),
        common::signer(),
        ORIGIN,
    )
    .expect("a log");
    let batch: Vec<&[u8]> = written.iter().map(Vec::as_slice).collect();
    log.append(&batch, None).expect("appended");
    log.prune(260).expect("pruned");
    for stray in ["tile/entries/x1", "tile/0/x1"] {
        std::fs::write(root.join(stray), b"stray").expect("written");
    }
    let reader = Reader::open(
        Directory::read_only(&root).expect("opened to read"),
        ORIGIN,
        &[Verifier::of(&common::signer()).expect("a verifier")],
    )
    .expect("a log");
    assert_eq!(
        reader.verify().expect("verified"),
        Verified {
            entries: 44,
            pruned: 256,
        }
    );
    assert_eq!(reader.entries(260).expect("read"), written[260..]);
}

/// Verifies: REQ-OBSERVE-129, REQ-OBSERVE-397. Technique: partition -- a
/// log pruned past its first tile, whose store holds of that tile its
/// bundle, its leaf tile, both or neither (a prune takes both; a prune cut
/// off, or a copy, may leave either). Oracle: specification -- a tile below
/// the minimum held whole is read and counted with the entries, and one the
/// store holds in part or not at all is pruned, its hashes held by the tile
/// above; either way the log reads as its head signs it.
#[test]
fn what_a_store_keeps_of_a_tile_below_the_minimum_is_read_whole_or_counted_pruned() {
    for (bundle, leaves) in [(false, false), (true, false), (false, true), (true, true)] {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("log");
        let written: Vec<Vec<u8>> = (0..300).map(entry).collect();
        let mut log = Log::open(
            Directory::open(&root).expect("a store"),
            common::signer(),
            ORIGIN,
        )
        .expect("a log");
        let batch: Vec<&[u8]> = written.iter().map(Vec::as_slice).collect();
        log.append(&batch, None).expect("appended");
        let first = ["tile/entries/000", "tile/0/000"]
            .map(|path| std::fs::read(root.join(path)).expect("the first tile"));
        log.prune(260).expect("pruned");
        for ((path, bytes), kept) in ["tile/entries/000", "tile/0/000"]
            .iter()
            .zip(&first)
            .zip([bundle, leaves])
        {
            if kept {
                std::fs::write(root.join(path), bytes).expect("written back");
            }
        }
        let reader = Reader::open(
            Directory::read_only(&root).expect("opened to read"),
            ORIGIN,
            &[Verifier::of(&common::signer()).expect("a verifier")],
        )
        .expect("a log");
        let whole = bundle && leaves;
        assert_eq!(
            reader.verify().expect("verified"),
            Verified {
                entries: if whole { 300 } else { 44 },
                pruned: if whole { 0 } else { 256 },
            },
            "bundle kept: {bundle}, leaf tile kept: {leaves}"
        );
        assert_eq!(reader.entries(260).expect("read"), written[260..]);
    }
}

/// Verifies: REQ-OBSERVE-397. Technique: metamorphic -- a pruned log whose
/// directories of bundles and of leaf tiles each hold a chain of groups
/// nested one deeper than an index of 64 bits is written (seven), and the
/// same log with the chain nested forty deep. Oracle: invariant -- the
/// reader lists no group deeper than an index's path goes, so it asks the
/// store as many times of either, and reads each as its head signs it.
#[test]
fn groups_nested_deeper_than_an_index_is_written_are_never_listed() {
    let calls_at = |depth: usize| {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("log");
        let written: Vec<Vec<u8>> = (0..300).map(entry).collect();
        let mut log = Log::open(
            Directory::open(&root).expect("a store"),
            common::signer(),
            ORIGIN,
        )
        .expect("a log");
        let batch: Vec<&[u8]> = written.iter().map(Vec::as_slice).collect();
        log.append(&batch, None).expect("appended");
        log.prune(260).expect("pruned");
        for level in ["tile/entries", "tile/0"] {
            let mut nested = root.join(level);
            for _ in 0..depth {
                nested.push("x001");
            }
            std::fs::create_dir_all(&nested).expect("made");
        }
        let calls = Rc::new(Cell::new(0));
        let reader = Reader::open(
            Counted {
                store: Directory::read_only(&root).expect("opened to read"),
                calls: Rc::clone(&calls),
            },
            ORIGIN,
            &[Verifier::of(&common::signer()).expect("a verifier")],
        )
        .expect("a log");
        assert_eq!(
            reader.verify().expect("verified"),
            Verified {
                entries: 44,
                pruned: 256,
            },
            "nested {depth} deep"
        );
        calls.get()
    };
    assert_eq!(calls_at(7), calls_at(40));
}

/// A store whose every call is counted, where its test reads the count.
#[derive(Debug)]
struct Counted {
    store: Directory,
    calls: Rc<Cell<u64>>,
}

impl Counted {
    fn called(&self) {
        self.calls.set(self.calls.get() + 1);
    }
}

impl Store for Counted {
    fn read(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        self.called();
        self.store.read(key)
    }

    fn create(&self, key: &str, bytes: &[u8]) -> io::Result<Created> {
        self.called();
        self.store.create(key, bytes)
    }

    fn remove(&self, key: &str) -> io::Result<()> {
        self.called();
        self.store.remove(key)
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.called();
        self.store.list(prefix)
    }

    fn head(&self) -> io::Result<Option<Vec<u8>>> {
        self.called();
        self.store.head()
    }

    fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> io::Result<Swapped> {
        self.called();
        self.store.swap(expected, head)
    }
}

/// Verifies: REQ-OBSERVE-397, REQ-OBSERVE-129. Technique: boundary -- a
/// head held to no key that names the largest tree of whole tiles a size
/// of 64 bits allows, and the largest tree, whose last tile ends at the
/// size's bound, each pruned at its last entry in a store of nothing
/// else, read whole and from its minimum. Oracle: specification -- the
/// tiles wholly below the signed minimum that the store does not hold are
/// pruned and counted, not looked for one by one: the reader asks the store
/// a handful of times, whatever the minimum, and refuses the log for the
/// first tile it needs and does not find (REQ-OBSERVE-129: a last tile
/// left partial is no tile a prune takes).
#[test]
fn a_minimum_of_any_size_is_counted_without_a_look_for_each_tile_below_it() {
    for size in [u64::MAX / 256 * 256, u64::MAX] {
        let directory = tempfile::tempdir().expect("a directory");
        let store = Directory::open(&directory.path().join("log")).expect("a store");
        let forged = Checkpoint {
            origin: ORIGIN.to_owned(),
            size,
            root: hash::EMPTY,
            anchored: None,
            pruned: Some(size),
        };
        let note = forged.signed(&mut common::signer()).expect("signed");
        assert_eq!(
            store.swap(None, note.as_bytes()).expect("swapped"),
            Swapped::Moved
        );
        let calls = Rc::new(Cell::new(0));
        let reader = Reader::unsigned(Counted {
            store,
            calls: Rc::clone(&calls),
        })
        .expect("a head");
        // The first tile the walk needs: a last tile left partial, which no
        // prune takes, or else the tile above the leaf tiles.
        let first = Tile::of(Level::Entries, size / WIDTH, size)
            .map_or_else(|| "tile/1/000".to_owned(), Tile::path);
        let verdict = reader.verify();
        assert!(
            matches!(&verdict, Err(Error::Absent { key }) if *key == first),
            "{size}: {verdict:?}"
        );
        let from = reader.entries(size);
        assert!(
            matches!(&from, Err(Error::Absent { .. })),
            "{size}: {from:?}"
        );
        // The head (1); for each walk a listing of the bundles and of the
        // leaf tiles (2 + 2); a last tile left partial looked for as its
        // bundle and its leaf tile, each by its name, the full tile's, a
        // listing of its partial forms and the full tile's again (8 + 8);
        // and, for the whole walk alone, the tile above the leaf tiles (1):
        // 22 at most, where a look for each tile below the minimum would be
        // 2^56.
        assert!(calls.get() <= 22, "{size}: {} calls", calls.get());
    }
}
