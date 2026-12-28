// SPDX-License-Identifier: Apache-2.0

//! The store held to any key, any payload and any damage (M0.17): what it
//! reads back is what was put, or a miss -- whatever a crash, a full disk or
//! somebody else left in its directory. A key that is not a name never
//! reaches the filesystem.

use std::path::{Path, PathBuf};

use atomos_cache::{Error, Store};
use proptest::collection::vec;
use proptest::prelude::*;

/// How long an entry's magic is, `atomos-cache` and a line feed: the bytes
/// that make a file an entry at all.
const MAGIC: usize = b"atomos-cache\n".len();

/// How long an entry's header is: the magic, then the payload's length.
const HEADER: usize = MAGIC + 8;

/// A directory of its own for one case, removed when the case ends.
fn place() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-cache-properties-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the case's own")
}

/// Where the store keeps `key`: its first two characters a directory, the
/// rest the file.
fn kept(root: &Path, key: &str) -> PathBuf {
    root.join(&key[..2]).join(&key[2..])
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        64,
        "Fewer than the tier's count: each case makes a store of its own on disk and writes, \
        damages and reads its entries there, where other properties stay in memory."
    ))]

    /// What is put under a key is what is got back, byte for byte, and a key
    /// never put is a miss.
    #[test]
    fn what_is_put_is_got_back(
        key in "[0-9a-f]{4,64}",
        other in "[0-9a-f]{4,64}",
        payload in vec(any::<u8>(), 0..4096),
    ) {
        let root = place();
        let store = Store::open(root.path()).expect("a store");
        store.put(&key, &payload).expect("written");
        prop_assert_eq!(store.get(&key).expect("read"), Some(payload));
        if other != key {
            prop_assert_eq!(store.get(&other).expect("read"), None);
        }
    }

    /// A key that is not at least four hexadecimal characters is refused,
    /// read or written, and nothing is made for it.
    #[test]
    fn any_key_that_is_not_a_name_is_refused(key in "\\PC{0,12}") {
        prop_assume!(!(key.len() >= 4 && key.chars().all(|c| c.is_ascii_hexdigit())));
        let root = place();
        let store = Store::open(root.path()).expect("a store");
        let read = store.get(&key);
        prop_assert!(matches!(read, Err(Error::BadKey { .. })), "{read:?}");
        let written = store.put(&key, b"payload");
        prop_assert!(matches!(written, Err(Error::BadKey { .. })), "{written:?}");
    }

    /// An entry cut short anywhere -- a crash before its bytes all reached
    /// the disk -- or whose header was changed is a miss, never a payload
    /// read wrong; and the store goes on, a put over it read back whole.
    #[test]
    fn an_entry_cut_short_or_marked_otherwise_is_a_miss(
        key in "[0-9a-f]{4,64}",
        payload in vec(any::<u8>(), 1..2048),
        cut in any::<usize>(),
        at in 0..MAGIC,
        byte in any::<u8>(),
    ) {
        let root = place();
        let store = Store::open(root.path()).expect("a store");
        store.put(&key, &payload).expect("written");
        let file = kept(root.path(), &key);
        let whole = std::fs::read(&file).expect("the entry");

        std::fs::write(&file, &whole[..cut % whole.len()]).expect("cut short");
        prop_assert_eq!(store.get(&key).expect("read"), None);

        let mut marked = whole.clone();
        prop_assume!(marked[at] != byte);
        marked[at] = byte;
        std::fs::write(&file, &marked).expect("marked otherwise");
        prop_assert_eq!(store.get(&key).expect("read"), None);

        store.put(&key, &payload).expect("written again");
        prop_assert_eq!(store.get(&key).expect("read"), Some(payload));
    }

    /// Requirement: Q-307 -- a download is checked against the digest it
    /// is named by on every read, and a broken one is thrown away and
    /// fetched again. Technique: fault injection, a property over every
    /// entry and every damage -- a byte of its payload changed anywhere, or
    /// the entry cut short anywhere past its magic. Oracle: the payload's
    /// SHA-256 is its name; a damaged entry is never served, is gone from
    /// the disk after the read, and the entry put in its stead is served.
    #[test]
    fn a_download_damaged_anywhere_is_never_served_and_taken_away(
        payload in vec(any::<u8>(), 1..2048),
        at in any::<usize>(),
        flip in 1..=u8::MAX,
        cut in any::<bool>(),
    ) {
        let root = place();
        let store = Store::open(root.path()).expect("a store");
        let key = hex::encode(atomos_cryptography::digest::content(&payload));
        let named = |bytes: &[u8]| hex::encode(atomos_cryptography::digest::content(bytes)) == key;
        store.put(&key, &payload).expect("written");
        prop_assert_eq!(store.held(&key, named).expect("read"), Some(payload.clone()));

        let file = kept(root.path(), &key);
        let mut whole = std::fs::read(&file).expect("the entry");
        // Past the magic: the bytes before the length are what make it an
        // entry at all, and a file without them is nobody's to take. A cut
        // leaves the header whole: the magic and the payload's length.
        let at = MAGIC + at % (whole.len() - MAGIC);
        if cut {
            whole.truncate(at.max(HEADER));
        } else {
            whole[at] ^= flip;
        }
        std::fs::write(&file, &whole).expect("damaged");
        prop_assert_eq!(store.held(&key, named).expect("read"), None);
        prop_assert!(!file.exists(), "taken away, so that it is fetched again");

        store.put(&key, &payload).expect("fetched again");
        prop_assert_eq!(store.held(&key, named).expect("read"), Some(payload));
    }
}

/// One entry of a case: in which place, how many bytes, how many seconds
/// before the oldest moment the case is at it was last used, and whether a
/// root reaches it.
type Drawn = (usize, usize, u64, bool);

/// The places a case's cache has, and how each lays out its entries.
const PLACES: [atomos_cache::collection::Place; 2] = [
    atomos_cache::collection::Place {
        name: "steps",
        layout: atomos_cache::collection::Layout::Store,
        retained: false,
    },
    atomos_cache::collection::Place {
        name: "packages/pool",
        layout: atomos_cache::collection::Layout::Files { ending: ".deb" },
        retained: false,
    },
];

/// The entries `drawn` laid into a cache at `root`, each by its place, name,
/// path, the bytes of the disk it takes, when it was last used and whether
/// a root reaches it -- the root registered, anchored at a record beside
/// it.
///
/// Each is weighed once it is on the disk, its blocks allocated: XFS counts
/// a fresh file's delayed allocation and its blocks both for an instant
/// while it allocates them (measurement 0334), and a weight read in that
/// instant is not the one the collection reads.
fn laid(root: &Path, drawn: &[Drawn]) -> Vec<(String, PathBuf, u64, std::time::SystemTime, bool)> {
    use atomos_cache::roots::{Anchor, Registration, Root, Roots};
    use atomos_cache::usage::Reference;
    // Past the grace, whatever is drawn: the grace has tests of its own.
    let oldest = std::time::SystemTime::now()
        - atomos_cache::collection::GRACE
        - atomos_cache::collection::GRACE;
    let store = Store::open(root.join("steps")).expect("a store");
    std::fs::create_dir_all(root.join("packages/pool")).expect("a pool");
    let mut laid = Vec::new();
    for (index, (place, bytes, before, reached)) in drawn.iter().enumerate() {
        let (name, path) = if *place == 0 {
            let key = format!("{index:064x}");
            store.put(&key, &vec![7; *bytes]).expect("kept");
            let path = kept(&root.join("steps"), &key);
            (key, path)
        } else {
            let name = format!("{index:064x}.deb");
            let path = root.join("packages/pool").join(&name);
            std::fs::write(&path, vec![7; *bytes]).expect("written");
            (name, path)
        };
        let used = oldest - std::time::Duration::from_secs(*before);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(used).and_then(|()| file.sync_all()))
            .expect("aged, and on the disk");
        let weighed =
            std::os::unix::fs::MetadataExt::blocks(&std::fs::metadata(&path).expect("there")) * 512;
        laid.push((
            format!("{} {name}", PLACES[*place].name),
            path,
            weighed,
            used,
            *reached,
        ));
    }
    let record = root.join("gw.manifest.json");
    std::fs::write(&record, "a record").expect("written");
    let references = laid
        .iter()
        .filter(|entry| entry.4)
        .map(|entry| {
            let (place, name) = entry.0.split_once(' ').expect("a place and a name");
            Reference::new(place, name)
        })
        .collect();
    Roots::of(root)
        .register(
            &Root {
                anchor: Anchor::File(record),
                identity: None,
                project: None,
                references,
            },
            Registration::Replacing,
        )
        .expect("registered");
    laid
}

/// A cache laid as `drawn` and collected under `cap`: without a cap, a
/// collection takes exactly what no root reaches; with one, it then takes
/// what is reached, longest unused first, until the cache fits -- and never
/// a file that is not an entry; what it says it kept and freed is what was
/// laid.
fn collected_as_laid(drawn: &[Drawn], cap: Option<u64>) -> Result<(), TestCaseError> {
    use atomos_cache::collection::{Domain, Policy};
    let root = place();
    let laid = laid(root.path(), drawn);
    let theirs = root.path().join("steps/ab/notes");
    std::fs::create_dir_all(root.path().join("steps/ab")).expect("made");
    std::fs::write(&theirs, b"not an entry").expect("written");
    let collected = Domain::new(root.path(), &PLACES)
        .collect(&Policy::reached(cap))
        .expect("collected");
    prop_assert!(theirs.exists(), "not an entry, never taken");
    let (kept, gone): (Vec<_>, Vec<_>) = laid.iter().partition(|entry| entry.1.exists());
    let bytes = |entries: &[&(String, PathBuf, u64, std::time::SystemTime, bool)]| {
        entries.iter().map(|entry| entry.2).sum::<u64>()
    };
    prop_assert_eq!(collected.kept.bytes, bytes(&kept));
    prop_assert_eq!(
        collected.unreached.bytes + collected.over_cap.bytes,
        bytes(&gone)
    );
    prop_assert!(
        kept.iter().all(|entry| entry.4),
        "nothing unreached is kept"
    );
    match cap {
        None => prop_assert!(
            gone.iter().all(|entry| !entry.4),
            "without a cap, nothing reached goes"
        ),
        Some(cap) => {
            prop_assert!(bytes(&kept) <= cap, "under the cap");
            // Least recently used: every reached entry that went was
            // used no later than every one kept.
            let latest_gone = gone
                .iter()
                .filter(|entry| entry.4)
                .map(|entry| entry.3)
                .max();
            let earliest_kept = kept.iter().map(|entry| entry.3).min();
            if let (Some(gone), Some(kept)) = (latest_gone, earliest_kept) {
                prop_assert!(gone <= kept, "the longest unused went first");
            }
            // And no more went than the cap needed: the last to go was
            // what took the cache over it.
            if let Some(last) = gone
                .iter()
                .filter(|entry| entry.4)
                .max_by_key(|entry| entry.3)
            {
                prop_assert!(bytes(&kept) + last.2 > cap, "no more than needed");
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        64,
        "Fewer than the tier's count: each case lays a cache of its own on disk and collects \
        it there."
    ))]

    /// Any cache, under any cap or none ([`collected_as_laid`]).
    #[test]
    fn a_collection_keeps_what_is_reached_and_under_a_cap_the_most_lately_used(
        drawn in vec((0..2usize, 0..2_000usize, 0..100_000u64, any::<bool>()), 0..40),
        cap in proptest::option::of(0..40_000u64),
    ) {
        collected_as_laid(&drawn, cap)?;
    }
}

/// The case the property shrank to on 2026-12-23, when a collection said it
/// freed a block more than the test had weighed -- one of the two read in
/// the instant XFS allocated a file (measurement 0334): thirteen entries,
/// six reached, under a cap short of three blocks.
#[test]
fn a_collection_of_thirteen_entries_under_a_cap_short_of_three_blocks_adds_up() {
    let drawn: [Drawn; 13] = [
        (1, 1320, 39899, false),
        (0, 325, 89932, false),
        (0, 61, 62609, true),
        (0, 374, 56973, false),
        (0, 465, 61081, false),
        (0, 1769, 92483, false),
        (0, 973, 2192, false),
        (1, 1301, 17217, true),
        (0, 216, 51455, true),
        (0, 803, 12158, true),
        (1, 1782, 96064, false),
        (0, 1018, 6323, true),
        (0, 1035, 20797, true),
    ];
    collected_as_laid(&drawn, Some(11_787)).expect("what was kept and freed adds up");
}
