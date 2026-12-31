// SPDX-License-Identifier: Apache-2.0

//! Deciding when to ask the cache, and what an answer means.
//!
//! The rules are short and the consequences are not: a hit puts a step's
//! result back, a miss means do the work, and *everything* that is not a
//! readable layer under this exact key is a miss.

mod common;

use std::fs;
use std::path::PathBuf;

use atomos_cache::Store;
use atomos_cryptography::digest::Framed;
use atomos_engine::keys::Key;
use atomos_engine::layer;
use atomos_engine::store::{Cache, Retention};
use atomos_modulekit::rootfs::{Entry, Rootfs};
use proptest::strategy::Strategy as _;
use tempfile::TempDir;

/// Whether a step's result was put back. Every result in these tests either
/// goes back whole or is a miss; one that stopped part of the way is a failure
/// of the test.
fn restored(cache: &Cache, key: &Key, image: &mut Rootfs) -> bool {
    cache
        .restore(key, image)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .is_some()
}

/// A cache on a directory.
fn cache_at(workspace: &TempDir) -> Cache {
    Cache::at(workspace.path()).expect("a usable cache")
}

/// A key that is a key, derived the way the planner derives one.
fn key() -> Key {
    crate_key(b"a step")
}

fn crate_key(seed: &[u8]) -> Key {
    use atomos_modulekit::step::Step;
    atomos_engine::keys::derive(
        Key::root(),
        &[1; 32],
        &Step::new(
            atomos_modulekit::module::ModuleId::new("thing"),
            "do it",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("seed", String::from_utf8_lossy(seed)),
        &[atomos_engine::keys::AuxInput {
            name: "seed".to_owned(),
            digest: atomos_cryptography::digest::content(seed),
        }],
    )
}

/// An image with one step's worth of change in it.
fn stepped() -> (Rootfs, std::collections::BTreeSet<String>) {
    let mut image = Rootfs::new();
    image
        .put("/etc/hostname", Entry::file("gw01\n", 0o644))
        .expect("written");
    let changed = image.take_changes();
    (image, changed)
}

#[test]
fn a_step_whose_result_was_kept_does_not_have_to_run() {
    let workspace = common::directory("hit");
    let cache = cache_at(&workspace);
    let (image, changed) = stepped();
    // Told before any step runs: what decides whose packages are fetched
    // ahead.
    assert!(!cache.holds(&key()), "nothing kept yet");

    cache
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");
    assert!(cache.holds(&key()));
    assert!(!cache.holds(&crate_key(b"another step")));

    let mut fresh = Rootfs::new();
    assert!(restored(&cache, &key(), &mut fresh));
    assert_eq!(fresh.read("/etc/hostname").expect("read"), b"gw01\n");
    assert!(
        fresh.take_changes().is_empty(),
        "what a layer put back is the step's own change, and the step is not running"
    );
}

/// Verifies: REQ-BUILD-725. Technique: equivalence partitions of the key
/// named -- one a result is kept under, one nothing is, one that is no key,
/// and a cache with no store. Oracle: `Cache::touched`'s documentation:
/// what names, of two builds that differ in a file, the step that wrote it.
#[test]
fn the_paths_a_kept_step_touched_are_read_by_the_key_its_record_names() {
    let workspace = common::directory("touched");
    let cache = cache_at(&workspace);
    let mut image = Rootfs::new();
    image
        .put("/etc/hostname", Entry::file("gw01\n", 0o644))
        .expect("written");
    image
        .put("/etc/motd", Entry::file("gone next\n", 0o644))
        .expect("written");
    image.take_changes();
    image
        .put("/etc/hostname", Entry::file("gw02\n", 0o644))
        .expect("written");
    image.remove("/etc/motd").expect("taken away");
    let changed = image.take_changes();
    cache
        .keep(
            &key(),
            &image,
            (
                (&changed, &std::collections::BTreeSet::new()),
                &std::collections::BTreeSet::new(),
            ),
            ("a step", "a module"),
        )
        .expect("kept");
    let touched = cache.touched(&key().to_string());
    assert_eq!(
        touched,
        Some(
            ["/etc/hostname", "/etc/motd"]
                .map(str::to_owned)
                .into_iter()
                .collect()
        ),
        "what it left and what it took away"
    );
    assert_eq!(
        cache.touched(&crate_key(b"another step").to_string()),
        None,
        "nothing kept"
    );
    assert_eq!(cache.touched("not a key"), None);
    assert_eq!(cache.touched(&"ab".repeat(16)), None, "too short");
    assert_eq!(Cache::none().touched(&key().to_string()), None);
}

#[test]
fn a_build_with_no_cache_asks_nothing_and_keeps_nothing() {
    let cache = Cache::none();
    let (image, changed) = stepped();

    cache
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("nowhere to keep it");
    assert!(!cache.holds(&key()));
    assert!(!restored(&cache, &key(), &mut Rootfs::new()));
}

#[test]
fn a_key_nobody_stored_is_a_miss() {
    let workspace = common::directory("miss");
    let cache = cache_at(&workspace);
    assert!(!restored(&cache, &key(), &mut Rootfs::new()));
}

#[test]
fn an_entry_that_is_not_what_was_kept_is_a_miss_rather_than_a_failure() {
    // Q-080: every entry carries the hash noted when it was kept. A byte that
    // changed on the disk since is a step that runs, never a layer served.
    let workspace = common::directory("damaged");
    let cache = cache_at(&workspace);
    let (image, changed) = stepped();
    cache
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let entry = only_entry(&workspace);
    let mut bytes = fs::read(&entry).expect("readable");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&entry, bytes).expect("written back");

    assert!(!restored(&cache, &key(), &mut Rootfs::new()));
}

#[test]
fn a_large_entry_is_checked_in_every_part_of_it() {
    // A package step's layer is hundreds of megabytes and is checked in pieces
    // on every core. Whole, it is served; a byte changed in any piece, not
    // only the last, is a miss.
    let workspace = common::directory("damaged-large");
    let cache = cache_at(&workspace);
    let mut image = Rootfs::new();
    let large: Vec<u8> = (0..5u32 << 20)
        .map(|index| index.to_le_bytes()[1])
        .collect();
    image
        .write("/usr/lib/large", &large, 0o644)
        .expect("written");
    let changed = image.take_changes();
    cache
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let mut warm = Rootfs::new();
    assert!(restored(&cache, &key(), &mut warm));
    assert_eq!(warm.entries(), image.entries());

    let entry = only_entry(&workspace);
    let mut bytes = fs::read(&entry).expect("readable");
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x01;
    fs::write(&entry, bytes).expect("written back");
    assert!(!restored(&cache, &key(), &mut Rootfs::new()));
}

#[test]
fn what_one_build_kept_another_build_finds() {
    // Two caches on one directory, because that is what two builds are.
    let workspace = common::directory("shared");
    let (image, changed) = stepped();

    cache_at(&workspace)
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let mut fresh = Rootfs::new();
    assert!(restored(&cache_at(&workspace), &key(), &mut fresh));
    assert_eq!(fresh.entries(), image.entries());
}

#[test]
fn two_steps_are_two_entries_and_neither_answers_for_the_other() {
    let workspace = common::directory("distinct");
    let cache = cache_at(&workspace);
    let (image, changed) = stepped();

    cache
        .keep(
            &crate_key(b"one"),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");
    assert!(!restored(&cache, &crate_key(b"two"), &mut Rootfs::new()));
}

#[test]
fn a_directory_that_became_a_link_comes_back_as_one() {
    // The layer records the link before the directory's contents, because it
    // is in path order. Put back in that order, the link would arrive first
    // and the contents would be left with no way to reach them -- which is
    // what a package that turns a directory into a link would hit on every
    // warm build.
    let workspace = common::directory("dir-to-link");
    let cache = cache_at(&workspace);
    let base = || {
        let mut image = Rootfs::new();
        image.write("/opt/thing", b"x", 0o644).expect("written");
        image
            .write("/opt/deeper/other", b"y", 0o644)
            .expect("written");
        image.take_changes();
        image
    };

    let mut image = base();
    image.remove("/opt").expect("removed");
    image.link("/opt", "/srv").expect("linked");
    let changed = image.take_changes();
    cache
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let mut warm = base();
    assert!(restored(&cache, &key(), &mut warm));
    assert_eq!(
        warm.entries(),
        image.entries(),
        "the same tree as the step left"
    );
}

#[test]
fn a_layer_that_cannot_go_back_whole_stops_the_build_rather_than_missing() {
    // Whole and matching its hash, and not something this image can take: a
    // removal through a link the image has where the layer expected a
    // directory. Part of the image may have changed by then, and running the
    // step over a tree that is half one state and half another is not what
    // the step would do anyway.
    let workspace = common::directory("midway");
    let cache = cache_at(&workspace);
    let mut image = Rootfs::new();
    image.write("/opt/thing", b"x", 0o644).expect("written");
    image.take_changes();
    image.remove("/opt/thing").expect("removed");
    let changed = image.take_changes();
    cache
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let mut elsewhere = Rootfs::new();
    elsewhere.link("/opt", "/srv").expect("linked");
    let error = cache
        .restore(&key(), &mut elsewhere)
        .expect_err("it stops rather than missing");
    assert!(
        matches!(error, layer::Error::Midway { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

/// The one entry in the step store.
fn only_entry(workspace: &TempDir) -> PathBuf {
    let steps = workspace.path().join("steps");
    let mut found: Vec<PathBuf> = files_under(&steps)
        .into_iter()
        .filter(|path| !path.starts_with(steps.join("staging")))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found.remove(0)
}

#[test]
fn a_layer_read_back_is_the_change_that_was_written() {
    // The two halves in one place: what the engine keeps is what the engine
    // encodes, so a hit is the same bytes a miss would have produced.
    let (image, changed) = stepped();
    let bytes = layer::encode(&image, &changed, &changed);

    let mut fresh = Rootfs::new();
    layer::apply(&mut fresh, &bytes).expect("a layer");
    assert_eq!(fresh.entries(), image.entries());
}

// --- what the registry served ------------------------------------------

/// The digest of some bytes, as a registry writes it.
fn digest_of(bytes: &[u8]) -> atomos_oci::digest::Digest {
    atomos_oci::digest::Digest::read(&format!(
        "sha256:{}",
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
    ))
    .expect("a digest")
}

#[test]
fn a_blob_that_was_kept_comes_back_without_asking_a_registry() {
    // A blob is addressed by the digest of its contents, so there is nothing
    // for a tag to move under and nothing to go stale.
    let workspace = common::directory("blob");
    let cache = Cache::at(workspace.path()).expect("a usable cache");
    let bytes = b"a layer of a container image".to_vec();
    let digest = digest_of(&bytes);

    cache.keep_blob(&digest, &bytes).expect("kept");
    assert_eq!(cache.blob(&digest, None), Some(bytes));
}

#[test]
fn a_blob_that_is_not_what_it_says_it_is_is_not_served() {
    // The whole reason a digest is the key: an entry that was damaged is
    // arbitrary code in the image, and re-hashing it costs a fraction of
    // fetching it again.
    let workspace = common::directory("damaged-blob");
    let cache = Cache::at(workspace.path()).expect("a usable cache");
    let digest = digest_of(b"what was asked for");

    let store = Store::open(workspace.path().join("blobs")).expect("the same directory");
    let key = digest.to_string().replace("sha256:", "");
    store.put(&key, b"something else").expect("stored");

    assert_eq!(cache.blob(&digest, None), None);
}

#[test]
fn a_download_is_had_from_the_store_where_it_holds_and_fetched_kept_and_held_otherwise() {
    // Requirement: Q-307 -- every download from the one cache, checked on
    // every read, fetched again if broken; never one that is not the file
    // named. Technique: state transition (empty, kept, damaged, fresh) with
    // fault injection (a byte of the kept file changed, a fetch that brings
    // another file). Oracle: the digest is the name; a fetch happens exactly
    // where the store holds no file that is it.
    use atomos_engine::store::{Downloaded, Undownloaded};
    let workspace = common::directory("download");
    let cache = Cache::at(workspace.path()).expect("a usable cache");
    let bytes = b"a file a signed list names".to_vec();
    let digest = digest_of(&bytes);
    let length = Some(bytes.len() as u64);
    let fetches = std::cell::Cell::new(0);
    let fetch = || {
        fetches.set(fetches.get() + 1);
        Ok::<_, std::convert::Infallible>(bytes.clone())
    };
    let had = |cache: &Cache| match cache.download(Retention::Collected, &digest, length, fetch) {
        Ok(Downloaded { bytes, unkept }) => {
            assert!(unkept.is_none(), "{unkept:?}");
            bytes
        }
        Err(Undownloaded::Unfetched(never)) => match never {},
        Err(Undownloaded::Mismatched { length, sha256 }) => {
            panic!("{length} bytes with {sha256}")
        }
    };

    assert_eq!(had(&cache), bytes, "fetched into an empty cache");
    assert_eq!(fetches.get(), 1);
    assert_eq!(had(&cache), bytes, "then from the store");
    assert_eq!(fetches.get(), 1, "and not fetched again");
    assert_eq!(had(&cache.clone().fresh()), bytes, "fresh, from the store");
    assert_eq!(fetches.get(), 1, "a fresh build fetches no download again");

    // A byte of the kept file changed on the disk: not served, taken away,
    // fetched again and kept again whole.
    let hex = digest.to_string().replace("sha256:", "");
    let entry = workspace
        .path()
        .join("blobs")
        .join(&hex[..2])
        .join(&hex[2..]);
    let mut damaged = std::fs::read(&entry).expect("the kept file");
    let last = damaged.len() - 1;
    damaged[last] ^= 0x20;
    std::fs::write(&entry, &damaged).expect("damaged");
    assert_eq!(cache.blob(&digest, length), None, "never served");
    assert!(!entry.exists(), "taken away");
    assert_eq!(had(&cache.clone().fresh()), bytes, "fetched again");
    assert_eq!(fetches.get(), 2);
    assert_eq!(
        cache.blob(&digest, length),
        Some(bytes.clone()),
        "kept again"
    );

    // Of another length than the list names: not served -- and kept, since
    // it is the file its digest names, and the list is what is wrong.
    assert_eq!(cache.blob(&digest, Some(1)), None);
    assert!(entry.exists(), "the file its digest names stays");

    // A fetch that brings another file: refused, said, and nothing kept.
    let other = digest_of(b"another name");
    let refused = cache.download(Retention::Collected, &other, None, || {
        Ok::<_, std::convert::Infallible>(b"not it".to_vec())
    });
    assert!(
        matches!(
            &refused,
            Err(Undownloaded::Mismatched { length: 6, sha256 })
                if *sha256 == digest_of(b"not it").to_string().replace("sha256:", "")
        ),
        "{refused:?}"
    );
    assert_eq!(cache.blob(&other, None), None, "nothing kept of it");
    // And what the fetch says is what the download says.
    let unfetched = cache.download(Retention::Collected, &other, None, || {
        Err("the archive did not answer")
    });
    assert!(
        matches!(
            unfetched,
            Err(Undownloaded::Unfetched("the archive did not answer"))
        ),
        "{unfetched:?}"
    );
}

#[test]
fn a_build_with_no_cache_keeps_no_blobs_and_finds_none() {
    let cache = Cache::none();
    let bytes = b"a layer".to_vec();
    let digest = digest_of(&bytes);

    cache
        .keep_blob(&digest, &bytes)
        .expect("nowhere to keep it");
    assert_eq!(cache.blob(&digest, None), None);
    // And nothing to mark used, nor anything noted.
    cache.marks_used(&digest);
    assert!(cache.used().is_empty());
}

#[test]
fn steps_and_blobs_do_not_share_a_key_space() {
    // Both are sixty-four hexadecimal characters and mean entirely different
    // things; one answering for the other would put a compressed tar where an
    // image's changes should be.
    let workspace = common::directory("spaces");
    let cache = cache_at(&workspace);

    let (image, changed) = stepped();
    cache
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let collided = atomos_oci::digest::Digest::read(&format!("sha256:{}", key()))
        .expect("a step key is the same shape as a digest");
    assert_eq!(
        cache.blob(&collided, None),
        None,
        "a step's key is not a blob's digest, whatever it looks like"
    );
}

#[test]
fn an_entry_under_a_name_that_is_not_its_own_is_a_miss() {
    // Two results, each whole and each sealed, swapped on the disk: what a
    // writer that took the wrong file would leave. Neither is served under
    // the other's name.
    let workspace = common::directory("swapped");
    let cache = Cache::at(workspace.path()).expect("a usable cache");
    let (image, changed) = stepped();
    let (one, other) = (crate_key(b"one step"), crate_key(b"another step"));
    cache
        .keep(
            &one,
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");
    cache
        .keep(
            &other,
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let steps = workspace.path().join("steps");
    let entries: Vec<PathBuf> = files_under(&steps)
        .into_iter()
        .filter(|path| !path.starts_with(steps.join("staging")))
        .collect();
    assert_eq!(entries.len(), 2, "{entries:?}");
    let (first, second) = (
        fs::read(&entries[0]).expect("read"),
        fs::read(&entries[1]).expect("read"),
    );
    fs::write(&entries[0], second).expect("swapped");
    fs::write(&entries[1], first).expect("swapped");

    assert!(!restored(&cache, &one, &mut Rootfs::new()));
    assert!(!restored(&cache, &other, &mut Rootfs::new()));
}

#[test]
fn where_a_registry_hands_out_tokens_is_kept_per_repository() {
    let workspace = common::directory("token-source");
    let cache = Cache::at(workspace.path()).expect("a usable cache");
    let address = "https://auth.example/token?scope=repository:library/debian:pull";
    assert_eq!(
        cache.token_source("registry.example", "library/debian"),
        None
    );

    cache
        .remember_token_source("registry.example", "library/debian", address)
        .expect("kept");
    assert_eq!(
        cache
            .token_source("registry.example", "library/debian")
            .as_deref(),
        Some(address)
    );
    assert_eq!(
        cache.token_source("registry.example", "library/other"),
        None,
        "a token is for one repository"
    );
    assert_eq!(
        Cache::at(workspace.path())
            .map(Cache::fresh)
            .expect("a usable cache")
            .token_source("registry.example", "library/debian"),
        None,
        "a fresh build asks the registry where"
    );

    let none = Cache::none();
    none.remember_token_source("registry.example", "library/debian", address)
        .expect("nowhere to keep it");
    assert_eq!(
        none.token_source("registry.example", "library/debian"),
        None
    );
}

fn files_under(root: &std::path::Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        for entry in fs::read_dir(&directory).expect("readable").flatten() {
            let path = entry.path();
            if path.is_dir() {
                left.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}

#[test]
fn a_fresh_build_keeps_what_it_makes_and_hands_out_nothing_it_made() {
    // Requirement: Q-307 -- `--fresh` runs every step again and nothing
    // more; a download still comes from the cache, held to its digest.
    // Technique: partition of what the cache holds -- what a build made
    // (a step's result, a remembered answer) and what was
    // downloaded (a blob). Oracle: the owner's answer; and a fresh build
    // does not stop storing, so the build after it is warm again.
    let workspace = common::directory("fresh");
    let fresh = Cache::at(workspace.path())
        .map(Cache::fresh)
        .expect("a usable cache");
    let (image, changed) = stepped();
    fresh
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");
    let bytes = b"a layer of a container image".to_vec();
    let digest = digest_of(&bytes);
    fresh.keep_blob(&digest, &bytes).expect("kept");
    let answer = atomos_engine::store::Remembered {
        state: [7; 32],
        releases: Vec::new(),
        since: std::time::UNIX_EPOCH,
        indexes: Vec::new(),
    };
    fresh.remember("the archive", &answer).expect("kept");
    fresh.keep_index_table("ab", b"a table").expect("kept");

    assert!(!fresh.holds(&key()), "a fresh build runs every step");
    assert!(
        !restored(&fresh, &key(), &mut Rootfs::new()),
        "no step's result"
    );
    assert_eq!(
        fresh.blob(&digest, None),
        Some(bytes.clone()),
        "a download, held to its digest"
    );
    assert_eq!(
        fresh.remembered("the archive"),
        None,
        "no remembered answer"
    );
    assert_eq!(fresh.index_table("ab"), None, "no index table");

    let next = cache_at(&workspace);
    assert!(restored(&next, &key(), &mut Rootfs::new()));
    assert_eq!(next.blob(&digest, None), Some(bytes));
    assert_eq!(next.remembered("the archive"), Some(answer));
    assert_eq!(next.index_table("ab"), Some(b"a table".to_vec()));
    assert_eq!(next.index_table("cd"), None, "kept under its index's hash");
    // And a build with no cache keeps nothing and says nothing went wrong.
    Cache::none()
        .keep_index_table("ab", b"a table")
        .expect("nowhere to keep it");
    assert_eq!(Cache::none().index_table("ab"), None);
}

// --- compressed blocks (Q-028) -------------------------------------------

/// A compressor that counts how often it is asked, so that a test can tell a
/// block that was found from one that was compressed again.
#[derive(Default)]
struct Counting(std::sync::atomic::AtomicUsize);

impl atomos_image::squashfs::Compressor for Counting {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, atomos_image::squashfs::Uncompressed> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(data.iter().rev().copied().collect())
    }
    fn id(&self) -> u16 {
        6
    }
}

fn asked(counting: &Counting) -> usize {
    counting.0.load(std::sync::atomic::Ordering::Relaxed)
}

#[test]
fn a_block_compressed_once_is_found_the_next_time_as_the_same_bytes() {
    use atomos_image::squashfs::Compressor as _;
    let workspace = common::directory("blocks");
    let cache = Cache::at(workspace.path()).expect("a usable cache");
    let counting = Counting::default();

    let first = cache.remembering(&counting, "test 1".to_owned());
    let made = first.compress(b"a block of a file").expect("compressed");
    first.finish().expect("kept");
    assert_eq!(asked(&counting), 1);

    let second = cache.remembering(&counting, "test 1".to_owned());
    assert_eq!(second.compress(b"a block of a file").expect("found"), made);
    assert_eq!(asked(&counting), 1, "found, not compressed again");

    // Another block is another block, and another compressor another name.
    second.compress(b"another block").expect("compressed");
    let other = cache.remembering(&counting, "test 2".to_owned());
    other.compress(b"a block of a file").expect("compressed");
    assert_eq!(asked(&counting), 3);
}

#[test]
fn a_fresh_build_keeps_blocks_and_finds_none_and_no_cache_keeps_nothing() {
    use atomos_image::squashfs::Compressor as _;
    let workspace = common::directory("blocks-fresh");
    let counting = Counting::default();

    let fresh = Cache::at(workspace.path())
        .map(Cache::fresh)
        .expect("a usable cache");
    let first = fresh.remembering(&counting, "test".to_owned());
    first.compress(b"a block").expect("compressed");
    first.compress(b"a block").expect("compressed again");
    assert_eq!(asked(&counting), 2, "a fresh build trusts nothing it finds");
    first.finish().expect("kept");

    let warm = Cache::at(workspace.path()).expect("the same cache");
    warm.remembering(&counting, "test".to_owned())
        .compress(b"a block")
        .expect("found");
    assert_eq!(
        asked(&counting),
        2,
        "but what it made is there for the next"
    );

    let none = Cache::none();
    let passing = none.remembering(&counting, "test".to_owned());
    passing.compress(b"a block").expect("compressed");
    assert_eq!(asked(&counting), 3);
    passing.finish().expect("nothing to keep");
}

#[test]
fn a_damaged_block_is_compressed_again_rather_than_served() {
    use atomos_image::squashfs::Compressor as _;
    let workspace = common::directory("blocks-damaged");
    let cache = Cache::at(workspace.path()).expect("a usable cache");
    let counting = Counting::default();
    let first = cache.remembering(&counting, "test".to_owned());
    let made = first.compress(b"a block").expect("compressed");
    first.finish().expect("kept");

    let entry = only_entry(&workspace);
    let mut bytes = fs::read(&entry).expect("readable");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&entry, bytes).expect("written back");

    let again = cache.remembering(&counting, "test".to_owned());
    assert_eq!(again.compress(b"a block").expect("compressed"), made);
    assert_eq!(asked(&counting), 2);
}

#[test]
fn blocks_that_cannot_be_kept_are_counted_and_the_image_is_made_anyway() {
    use atomos_image::squashfs::Compressor as _;

    let workspace = common::directory("blocks-unkept");
    let cache = Cache::at(workspace.path()).expect("a usable cache");
    let steps = workspace.path().join("steps");
    let read_only =
        atomos_testkit::read_only::ReadOnly::every_directory_of(&steps).expect("read-only");

    let counting = Counting::default();
    let remembering = cache.remembering(&counting, "test".to_owned());
    assert!(
        format!("{remembering:?}").contains("test"),
        "{remembering:?}"
    );
    assert_eq!(remembering.id(), 6, "the compressor it stands in for");
    remembering
        .compress(b"a block")
        .expect("compressed all the same");
    let said = remembering.finish().expect_err("said").to_string();
    drop(read_only);
    assert!(said.contains("1 compressed block"), "{said}");
}

// --- a result that cannot go back, in a build ---------------------------

/// A module whose step writes one file, and says nothing of what it
/// reads or writes.
struct Undeclared;

impl atomos_modulekit::module::Module for Undeclared {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("writes")
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Undeclared {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(vec![atomos_modulekit::step::Step::new(
            atomos_modulekit::module::ModuleId::new("writes"),
            "write a file",
            atomos_modulekit::limit::Limit::minutes(1),
        )])
    }

    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        build: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        build
            .image
            .write("/etc/written", b"x", 0o644)
            .map_err(|source| {
                atomos_modulekit::module::Error::tree(
                    atomos_modulekit::module::ModuleId::new("writes"),
                    "writing",
                    source,
                )
            })
    }
}

#[test]
fn a_build_whose_cached_step_cannot_go_back_stops_and_says_which_step() {
    use atomos_engine::{plan, run};

    let workspace = common::directory("midway-build");
    let cache = cache_at(&workspace);
    let registry = atomos_modulekit::registry::Registry::new(vec![Box::new(Undeclared)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("registers");
    let config = common::config("");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");

    // What the step is kept as: a file under /opt removed. Put back into an
    // image where /opt is a link, it stops at the removal.
    let mut kept = Rootfs::new();
    kept.write("/opt/thing", b"x", 0o644).expect("written");
    kept.take_changes();
    kept.remove("/opt/thing").expect("removed");
    let changed = kept.take_changes();
    cache
        .keep(
            &plan.steps[0].key,
            &kept,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let mut image = Rootfs::new();
    image.link("/opt", "/srv").expect("linked");
    let error = run::run(
        &plan,
        &registry,
        &mut image,
        &atomos_modulekit::sources::Sources::new("/nonexistent"),
        &atomos_modulekit::sandbox::Refusing,
        &cache,
    )
    .expect_err("it stops");
    let said = error.to_string();
    assert!(matches!(error, run::Error::Restore { .. }), "{said}");
    assert!(
        said.contains("write a file") && said.contains("--fresh"),
        "{said}"
    );
    // Said once, as a whole chain is: as the error's cause it was said again
    // after the remedy.
    let chain = atomos_error::said(&error);
    assert_eq!(chain.matches("write a file").count(), 1, "{chain}");
}

#[test]
fn an_entry_that_is_sealed_and_not_a_layer_is_a_miss() {
    // Its hash matches, so nothing changed on the disk -- and what was kept is
    // not something this version reads, which is a step that runs.
    let workspace = common::directory("foreign");
    let cache = cache_at(&workspace);
    let (image, changed) = stepped();
    cache
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    // Framed the way the store frames an entry, sealed the way the engine
    // seals one of less than a mebibyte -- one framed digest of the name it
    // is kept under, its length, and its one piece's hash (§13): only what
    // is inside is foreign. The store keeps a name as a directory of its first two
    // characters and a file of the rest.
    let path = only_entry(&workspace);
    let name = format!(
        "{}{}",
        path.parent()
            .and_then(|directory| directory.file_name())
            .expect("a directory")
            .to_string_lossy(),
        path.file_name().expect("a file").to_string_lossy()
    );
    let foreign = b"not a layer";
    let mut seal = Framed::new("atomos kept entry");
    seal.field(name.as_bytes())
        .field(&(foreign.len() as u64).to_le_bytes())
        .field(&atomos_cryptography::digest::content(foreign));
    let mut sealed = seal.finish().to_vec();
    sealed.extend_from_slice(foreign);
    let mut entry = b"atomos-cache\n".to_vec();
    entry.extend_from_slice(&(sealed.len() as u64).to_le_bytes());
    entry.extend_from_slice(&sealed);
    fs::write(path, entry).expect("written over");

    assert!(!restored(&cache, &key(), &mut Rootfs::new()));
}

// --- the packages atomos built, noted beside the tree -------------------

/// A module of two steps, each writing a file of its own and noting a
/// version of the same package atomos built.
struct Noting;

impl atomos_modulekit::module::Module for Noting {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("notes")
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Noting {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(["1", "2"]
            .map(|version| {
                atomos_modulekit::step::Step::new(
                    atomos_modulekit::module::ModuleId::new("notes"),
                    format!("install version {version}"),
                    atomos_modulekit::limit::Limit::minutes(1),
                )
                .with("version", version)
                .reads_nothing()
                .writes(atomos_modulekit::effects::Place::path(format!(
                    "/etc/{version}"
                )))
            })
            .into())
    }

    fn run(
        &self,
        step: &atomos_modulekit::step::Step,
        build: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        let version = &step.inputs["version"];
        build
            .image
            .write(&format!("/etc/{version}"), b"x", 0o644)
            .map_err(|source| {
                atomos_modulekit::module::Error::tree(
                    atomos_modulekit::module::ModuleId::new("notes"),
                    "writing",
                    source,
                )
            })?;
        build.image.note_built(noted(version));
        build.image.note_implied(made_below_a_link(version));
        Ok(())
    }
}

/// The package [`Noting`] notes, of `version`.
fn noted(version: &str) -> atomos_modulekit::packages::Built {
    atomos_modulekit::packages::Built {
        name: "atomos-example".to_owned(),
        version: version.to_owned(),
        architecture: "amd64".to_owned(),
        sha256: version.repeat(64),
        source: "https://example.org/example.tar.gz".to_owned(),
    }
}

/// The directory [`Noting`] notes as made below a link, for `version`.
fn made_below_a_link(version: &str) -> atomos_modulekit::packages::Implied {
    atomos_modulekit::packages::Implied {
        package: "atomos-example".to_owned(),
        member: format!("opt/{version}/x"),
        link: "opt".to_owned(),
        target: "/srv/none".to_owned(),
        directory: format!("srv/none/{version}"),
    }
}

/// Verifies: REQ-ENGINE-7. Technique: a run, then the same run from the
/// cache. Oracle: the notes of the run that ran.
#[test]
fn what_a_step_noted_of_a_package_atomos_built_comes_back_with_its_result() {
    // The record names a package atomos built by what its step noted (Q-084):
    // a step from the cache notes it again, as the step that ran did, and a
    // later step's note of the same package is the one that stands.
    use atomos_engine::miss::Outcome;
    use atomos_engine::{plan, run};

    let workspace = common::directory("noted-build");
    let cache = cache_at(&workspace);
    let registry = atomos_modulekit::registry::Registry::new(vec![Box::new(Noting)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("registers");
    let config = common::config("");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    let built = || {
        let mut image = Rootfs::new();
        let report = run::run(
            &plan,
            &registry,
            &mut image,
            &atomos_modulekit::sources::Sources::new("/nonexistent"),
            &atomos_modulekit::sandbox::Refusing,
            &cache,
        )
        .expect("built");
        assert_eq!(image.built(), [], "taken out of the image, step by step");
        assert_eq!(image.implied(), [], "taken out of the image, step by step");
        report
    };
    let from_the_cache = |report: &run::Report| -> Vec<bool> {
        report
            .outcomes
            .iter()
            .map(Outcome::from_the_cache)
            .collect()
    };
    let ran = built();
    assert_eq!(from_the_cache(&ran), [false, false]);
    assert_eq!(ran.built, [noted("2")]);
    // Every directory made below a link is said, each step's in its order.
    assert_eq!(
        ran.implied,
        [made_below_a_link("1"), made_below_a_link("2")]
    );
    let again = built();
    assert_eq!(from_the_cache(&again), [true, true]);
    assert_eq!(again.built, ran.built);
    assert_eq!(again.implied, ran.implied);
}

#[test]
fn what_a_step_used_when_it_ran_is_used_again_whenever_its_result_is_served() {
    // A step served from the cache does not run, and reads nothing of what
    // it was made of: what it used is kept beside its result and noted again,
    // so that a build whose every step is a hit still reaches the recipe's
    // result and the packages the steps were made of (Nix's references).
    use atomos_cache::usage::Reference;
    let workspace = common::directory("references");
    let (image, changed) = stepped();
    let used: std::collections::BTreeSet<Reference> = [
        Reference::new("recipes", &"a".repeat(64)),
        Reference::new("packages/pool", &format!("{}.deb", "b".repeat(64))),
    ]
    .into_iter()
    .collect();
    let first = cache_at(&workspace);
    first
        .keep(
            &key(),
            &image,
            ((&changed, &changed), &used),
            ("a step", "a module"),
        )
        .expect("kept");
    let kept = first.used();
    assert_eq!(kept.len(), 2, "the result and its references: {kept:?}");
    assert!(kept.iter().all(|reference| reference.place == "steps"));
    drop(first);

    let second = cache_at(&workspace);
    assert!(restored(&second, &key(), &mut Rootfs::new()));
    let served = second.used();
    assert!(used.is_subset(&served), "{served:?}");
    assert!(
        kept.is_subset(&served),
        "and the result and its references themselves"
    );

    // A step that used nothing beside the tree keeps nothing beside its
    // result, and a list that does not read is a list of nothing.
    let other = crate_key(b"another step");
    let third = cache_at(&workspace);
    third
        .keep(
            &other,
            &image,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");
    assert_eq!(third.used().len(), 1, "the result alone");
    for path in files_under(&workspace.path().join("steps")) {
        let bytes = fs::read(&path).expect("read");
        if bytes.windows(13).any(|window| window == b"packages/pool") {
            let mut damaged = bytes.clone();
            let at = damaged.len() - 2;
            damaged[at] ^= 0x20;
            fs::write(&path, damaged).expect("damaged");
        }
    }
    let fourth = cache_at(&workspace);
    assert!(restored(&fourth, &key(), &mut Rootfs::new()), "still a hit");
    assert!(
        !fourth
            .used()
            .iter()
            .any(|reference| reference.place == "recipes"),
        "a damaged list notes nothing"
    );
}

#[test]
fn the_first_step_to_run_is_the_first_whose_result_is_not_kept() {
    use atomos_engine::{plan, run};

    let workspace = common::directory("first-to-run");
    let cache = cache_at(&workspace);
    let registry = atomos_modulekit::registry::Registry::new(vec![Box::new(Undeclared)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("registers");
    let planned = |seed: &[u8]| plan::Planned {
        step: atomos_modulekit::step::Step::new(
            atomos_modulekit::module::ModuleId::new("writes"),
            "write a file",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        module: atomos_modulekit::module::ModuleId::new("writes"),
        key: crate_key(seed),
        own: crate_key(seed),
        installs: false,
    };
    let mut plan = plan::Plan {
        steps: vec![planned(b"the first step"), planned(b"the second step")],
    };
    let first = |cache: &Cache| run::first_to_run(&plan, &registry, cache, None);
    assert_eq!(first(&cache), 0, "nothing kept: every step runs");

    let (image, changed) = stepped();
    let keep = |key: &Key| {
        cache
            .keep(
                key,
                &image,
                ((&changed, &changed), &std::collections::BTreeSet::new()),
                ("a step", "a module"),
            )
            .expect("kept");
    };
    keep(&plan.steps[0].key);
    assert_eq!(first(&cache), 1, "the first kept: the second runs");
    keep(&plan.steps[1].key);
    assert_eq!(first(&cache), 2, "both kept: none runs");
    // A build told to be fresh, or one with no cache, runs every step; and
    // a step of a module nobody registered is one that runs, to fail.
    assert_eq!(first(&cache.clone().fresh()), 0);
    assert_eq!(first(&Cache::none()), 0);
    plan.steps[1].module = atomos_modulekit::module::ModuleId::new("unregistered");
    assert_eq!(run::first_to_run(&plan, &registry, &cache, None), 1);
}

/// A tree of directories, files and links laid on the disk below `top`:
/// each path's names from a small alphabet, so that paths share
/// directories; a path that would sit inside a file or a link, or that a
/// directory made already, laid as nothing.
fn leaves_laid(top: &std::path::Path, leaves: &[(Vec<&str>, Leaf)]) {
    use std::os::unix::fs::PermissionsExt as _;
    for (names, leaf) in leaves {
        let at = names
            .iter()
            .fold(top.to_path_buf(), |at, name| at.join(name));
        let parents_free = (1..names.len()).all(|depth| {
            let above = names[..depth]
                .iter()
                .fold(top.to_path_buf(), |at, name| at.join(name));
            fs::symlink_metadata(&above).map_or(true, |found| found.is_dir())
        });
        if !parents_free || fs::symlink_metadata(&at).is_ok() {
            continue;
        }
        if let Some(parent) = at.parent() {
            fs::create_dir_all(parent).expect("its directories");
        }
        match leaf {
            Leaf::File(mode, bytes) => {
                fs::write(&at, bytes).expect("a file");
                fs::set_permissions(&at, fs::Permissions::from_mode(*mode)).expect("its mode");
            }
            Leaf::Link(target) => std::os::unix::fs::symlink(target, &at).expect("a link"),
            Leaf::Directory(mode) => {
                fs::create_dir(&at).expect("a directory");
                fs::set_permissions(&at, fs::Permissions::from_mode(*mode)).expect("its mode");
            }
        }
    }
}

/// What a generated path holds.
#[derive(Debug, Clone)]
enum Leaf {
    /// A file of these permission bits and bytes.
    File(u32, Vec<u8>),
    /// A link to this target.
    Link(String),
    /// A directory of these permission bits, with room for its owner.
    Directory(u32),
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BUILD-726. Technique: property -- any tree of
    /// directories, files and links. Oracle: differential: the store's
    /// reading of a tree it keeps (`atomos_cache::content::tree::read`, at
    /// the epoch, nothing declared) and the recipe's reading of an artefact
    /// (`atomos_recipe::artefact::Artefact::read`) are one description of one tree,
    /// named alike (ruling 10 of 2026-12-27).
    #[test]
    fn the_store_and_a_recipe_read_one_tree_alike(
        leaves in proptest::collection::vec(
            (
                proptest::collection::vec(
                    proptest::sample::select(vec!["a", "b", "lib", "a-b"]),
                    1..4,
                ),
                proptest::prop_oneof![
                    (0o400..=0o777_u32, proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64))
                        .prop_map(|(mode, bytes)| Leaf::File(mode, bytes)),
                    "[a-z/.]{1,12}".prop_map(Leaf::Link),
                    (0o700..=0o777_u32).prop_map(Leaf::Directory),
                ],
            ),
            0..12,
        ),
    ) {
        let top = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        leaves_laid(top.path(), &leaves);
        let none = std::collections::BTreeMap::new();
        let kept = atomos_cache::content::tree::read(
            top.path(),
            &atomos_cache::content::tree::Reading {
                times: atomos_cache::content::tree::Times::Epoch(atomos_tree_digest::Time::EPOCH),
                capabilities: &none,
            },
        )
        .expect("the store reads it");
        let built = atomos_recipe::artefact::Artefact::read(top.path()).expect("the recipe reads it");
        proptest::prop_assert_eq!(kept.tree.digest(), built.output());
    }
}
