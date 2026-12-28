// SPDX-License-Identifier: Apache-2.0

//! The store held to any key, any payload and any damage (M0.17): what it
//! reads back is what was put, or a miss -- whatever a crash, a full disk or
//! somebody else left in its directory. A key that is not a name never
//! reaches the filesystem.
//!
//! Its two formats of its own held to their writers: an entry's header and
//! a lease's file, each written read back as itself, and each cut short at
//! any byte never read as another; and the seeds of the fuzz targets that
//! read them, `read_cache_entry_header` and `read_cache_lease`, held to
//! what those writers write now -- `ATOMOS_BLESS=1 cargo test -p
//! atomos-cache --test properties` writes them again.

use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use atomos_cache::header::{self, Header};
use atomos_cache::lease::{self, Holder};
use atomos_cache::roots::Anchor;
use atomos_cache::{Error, Store};
use atomos_testkit::golden;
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
    // Fewer than the tier's count: each case makes a store of its own on
    // disk and writes, damages and reads its entries there, where other
    // properties stay in memory.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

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
        let key = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&payload));
        let named = |bytes: &[u8]| atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes)) == key;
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
    use atomos_cache::roots::{Registration, Root, Roots};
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
    // Fewer than the tier's count: each case lays a cache of its own on
    // disk and collects it there.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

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

/// How long the magic of an entry kept compressed is, `atomos-cache-zstd`
/// and a line feed.
const COMPRESSED_MAGIC: usize = b"atomos-cache-zstd\n".len();

/// Any header an entry is written with: one kept as it is or one kept
/// compressed, of any lengths.
fn headers() -> impl Strategy<Value = Header> {
    prop_oneof![
        any::<u64>().prop_map(|holds| Header::Plain { holds }),
        (any::<u64>(), any::<u64>()).prop_map(|(frame, holds)| Header::Compressed { frame, holds }),
    ]
}

/// Any build a lease is taken for: its root anchored at an absolute path of
/// any bytes but the null, at a name a root can have, or at nothing; and
/// its command's project of any name, or none.
fn holders() -> impl Strategy<Value = Holder> {
    let anchors = prop_oneof![
        vec(1..=u8::MAX, 0..32).prop_map(|path| {
            let mut absolute = vec![b'/'];
            absolute.extend(path);
            Anchor::File(PathBuf::from(std::ffi::OsString::from_vec(absolute)))
        }),
        "[A-Za-z0-9_+-][A-Za-z0-9._+-]{0,23}".prop_map(Anchor::Named),
    ];
    (
        proptest::option::of(anchors),
        proptest::option::of(any::<String>()),
    )
        .prop_map(|(anchor, project)| Holder { anchor, project })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Technique: property, round trip. Oracle: the header's writer -- any
    /// header written reads back as itself, as long as where its payload
    /// starts, whatever follows it.
    #[test]
    fn any_header_written_reads_back_as_itself_whatever_follows_it(
        written in headers(),
        payload in vec(any::<u8>(), 0..64),
    ) {
        let mut entry = written.written();
        prop_assert_eq!(entry.len() as u64, written.start());
        entry.extend(&payload);
        prop_assert_eq!(header::read(&entry), Ok(written));
    }

    /// Technique: property, boundary -- every proper prefix of a written
    /// header, a crash's cut at every byte. Oracle: `header::read`'s
    /// documentation -- cut short where the prefix holds its magic whole,
    /// nobody's where it does not, and never read as another header.
    #[test]
    fn every_proper_prefix_of_a_written_header_is_refused_and_never_read_as_another(
        written in headers(),
    ) {
        let bytes = written.written();
        let magic = match written {
            Header::Plain { .. } => MAGIC,
            Header::Compressed { .. } => COMPRESSED_MAGIC,
        };
        for cut in 0..bytes.len() {
            let refused = if cut < magic {
                header::Error::Foreign
            } else {
                header::Error::Cut
            };
            prop_assert_eq!(header::read(&bytes[..cut]), Err(refused), "cut at {}", cut);
        }
    }

    /// Technique: property, round trip. Oracle: the lease's writer -- any
    /// holder written reads back as itself.
    #[test]
    fn any_lease_s_holder_written_reads_back_as_itself(holder in holders()) {
        prop_assert_eq!(lease::read(&holder.written()), Ok(holder));
    }

    /// Technique: property, boundary -- every prefix of a written lease, a
    /// crash's cut at every byte. Oracle: `lease::read`'s documentation --
    /// a prefix is refused, or read as a holder written as exactly that
    /// prefix, its whole lines: never another anchor or another project.
    #[test]
    fn every_prefix_of_a_written_lease_reads_as_its_whole_lines_alone(holder in holders()) {
        let written = holder.written();
        for cut in 0..=written.len() {
            // Every byte of a lease's file is ASCII: hexadecimal, or a name
            // a root can have.
            let prefix = &written[..cut];
            match lease::read(prefix) {
                Ok(read) => prop_assert_eq!(read.written(), prefix, "cut at {}", cut),
                Err(_) => prop_assert!(!prefix.is_empty() && !prefix.ends_with('\n'), "cut at {}", cut),
            }
        }
    }
}

/// `seeds` held to the files of the fuzz target `target`'s corpus by the
/// one compare-or-bless, which `ATOMOS_BLESS=1` writes them by.
fn seeded(target: &str, seeds: &[(&str, Vec<u8>)]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    for (file, seed) in seeds {
        golden::held(directory.join(file), seed);
    }
}

/// Technique: golden, the seeds of the two fuzz targets. Oracle: the
/// owners' writers, `Header::written` and `Holder::written`: an entry kept
/// as it is with its payload, one kept compressed, the shortest and the
/// longest lengths, and a lease of each line and of both; each with a copy
/// a crash cut short.
#[test]
fn the_seeds_of_the_header_s_and_the_lease_s_fuzz_targets_are_what_their_writers_write() {
    let compressed = Header::Compressed {
        frame: 4_096,
        holds: 1 << 20,
    }
    .written();
    seeded(
        "read_cache_entry_header",
        &[
            (
                "seed-plain",
                [Header::Plain { holds: 9 }.written(), b"a payload".to_vec()].concat(),
            ),
            ("seed-compressed", compressed.clone()),
            ("seed-empty", Header::Plain { holds: 0 }.written()),
            (
                "seed-largest",
                Header::Compressed {
                    frame: u64::MAX,
                    holds: u64::MAX,
                }
                .written(),
            ),
            ("seed-cut", compressed[..compressed.len() - 5].to_vec()),
        ],
    );
    let file = Anchor::File(PathBuf::from("/srv/gw.manifest.json"));
    let both = Holder {
        anchor: Some(file.clone()),
        project: Some("office".to_owned()),
    }
    .written();
    let leased = |anchor: Option<&Anchor>, project: Option<&str>| {
        Holder {
            anchor: anchor.cloned(),
            project: project.map(str::to_owned),
        }
        .written()
        .into_bytes()
    };
    seeded(
        "read_cache_lease",
        &[
            ("seed-anchor", leased(Some(&file), None)),
            (
                "seed-named-and-project",
                leased(Some(&Anchor::Named("scan".to_owned())), Some("lobby")),
            ),
            // A project's name of any text, a line break and a space among
            // it; and the empty one.
            ("seed-project", leased(None, Some("office\n2 "))),
            ("seed-empty-project", leased(None, Some(""))),
            ("seed-cut", both.as_bytes()[..both.len() - 4].to_vec()),
        ],
    );
}
