// SPDX-License-Identifier: Apache-2.0

//! Deciding when to ask the cache, and what an answer means.
//!
//! The rules are short and the consequences are not: a hit puts a step's
//! result back, a miss means do the work, and *everything* that is not a
//! readable layer under this exact key is a miss.

use std::fs;
use std::path::PathBuf;

use atomos_cache::Store;
use atomos_engine::keys::{Key, digest};
use atomos_engine::layer;
use atomos_engine::store::Cache;
use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry};

/// Whether a step's result was put back. Every result in these tests either
/// goes back whole or is a miss; one that stopped part of the way is a failure
/// of the test.
fn restored(cache: &Cache, key: &Key, image: &mut Rootfs) -> bool {
    cache
        .restore(key, image)
        .unwrap_or_else(|error| panic!("{error}"))
        .is_some()
}

/// A cache directory of its own per test.
struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "atomos-cache-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The base image a test's steps are built on.
const BASE: &str = "sha256:00000000000000000000000000000000000000000000000000000000000000aa";

/// A cache on a directory, for steps built on [`BASE`].
fn on_base(workspace: &Workspace) -> Cache {
    Cache::at(&workspace.0).expect("a usable cache").on(BASE)
}

/// A key that is a key, derived the way the planner derives one.
fn key() -> Key {
    crate_key(b"a step")
}

fn crate_key(seed: &[u8]) -> Key {
    use atomos_modulekit::Step;
    atomos_engine::keys::derive(
        Key::root(),
        1,
        &Step::new("thing", "do it", atomos_modulekit::Limit::minutes(1))
            .with("seed", String::from_utf8_lossy(seed)),
        &[atomos_engine::keys::AuxInput {
            name: "seed".to_owned(),
            digest: digest(seed),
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
    let workspace = Workspace::new("hit");
    let cache = on_base(&workspace);
    let (image, changed) = stepped();

    cache
        .keep(&key(), &image, &changed, &changed)
        .expect("kept");

    let mut fresh = Rootfs::new();
    assert!(restored(&cache, &key(), &mut fresh));
    assert_eq!(fresh.read("/etc/hostname").expect("read"), b"gw01\n");
    assert!(
        fresh.take_changes().is_empty(),
        "what a layer put back is the step's own change, and the step is not running"
    );
}

#[test]
fn a_build_with_no_cache_asks_nothing_and_keeps_nothing() {
    let cache = Cache::none();
    let (image, changed) = stepped();

    cache
        .keep(&key(), &image, &changed, &changed)
        .expect("nowhere to keep it");
    assert!(!restored(&cache, &key(), &mut Rootfs::new()));
}

#[test]
fn a_project_s_own_step_is_kept_with_the_project_and_only_there() {
    // Q-213: an app's build is the project's work, kept beside it in
    // `.atomos/cache`; every other step on the build machine.
    let workspace = Workspace::new("project");
    let project = workspace.0.join("shop-project");
    let cache = on_base(&workspace)
        .with_project(&project)
        .expect("the project's cache");
    let own = atomos_modulekit::Step::new(
        "apps",
        "Build app: shop on bun",
        atomos_modulekit::Limit::minutes(1),
    )
    .kept_with_its_project();
    let other = atomos_modulekit::Step::new(
        "hostname",
        "Set hostname",
        atomos_modulekit::Limit::minutes(1),
    );
    let (image, changed) = stepped();
    cache
        .of(&own)
        .keep(&key(), &image, &changed, &changed)
        .expect("kept");
    let entries = |at: &std::path::Path| {
        fs::read_dir(at)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_name() != "staging")
            .count()
    };
    assert_eq!(
        entries(&project.join(".atomos/cache")),
        1,
        "beside the project"
    );
    assert_eq!(
        entries(&workspace.0.join("steps")),
        0,
        "not on the build machine"
    );
    assert!(restored(&cache.of(&own), &key(), &mut Rootfs::new()));
    assert!(
        !restored(&cache.of(&other), &key(), &mut Rootfs::new()),
        "another step asks the build machine's"
    );
    // A project whose `.atomos` or cache is a link, or no folder, has none:
    // the cache would keep, and throw away, wherever it pointed.
    for (name, made) in [
        ("linked", "link"),
        ("cache-linked", "cache link"),
        ("filed", "file"),
    ] {
        let elsewhere = workspace.0.join(format!("{name}-elsewhere"));
        fs::create_dir_all(&elsewhere).expect("somewhere else");
        let project = workspace.0.join(name);
        fs::create_dir_all(&project).expect("a project");
        match made {
            "link" => std::os::unix::fs::symlink(&elsewhere, project.join(".atomos")),
            "cache link" => fs::create_dir_all(project.join(".atomos")).and_then(|()| {
                std::os::unix::fs::symlink(&elsewhere, project.join(".atomos/cache"))
            }),
            _ => fs::write(project.join(".atomos"), "x"),
        }
        .expect("made");
        let refused = on_base(&workspace)
            .with_project(&project)
            .expect_err("not a folder of its own");
        let said = format!(
            "{refused}: {}",
            std::error::Error::source(&refused).expect("why")
        );
        assert!(said.contains("a folder of its own"), "{name}: {said}");
        assert!(
            said.contains(if made == "file" {
                "no folder"
            } else {
                "a link"
            }),
            "{said}"
        );
    }
    // A build that keeps nothing keeps nothing with its project either.
    let none = Cache::none()
        .with_project(&project)
        .expect("the project's cache");
    assert!(!restored(&none.of(&own), &key(), &mut Rootfs::new()));
}

#[test]
fn a_key_nobody_stored_is_a_miss() {
    let workspace = Workspace::new("miss");
    let cache = on_base(&workspace);
    assert!(!restored(&cache, &key(), &mut Rootfs::new()));
}

#[test]
fn an_entry_that_is_not_what_was_kept_is_a_miss_rather_than_a_failure() {
    // Q-080: every entry carries the hash noted when it was kept. A byte that
    // changed on the disk since is a step that runs, never a layer served.
    let workspace = Workspace::new("damaged");
    let cache = on_base(&workspace);
    let (image, changed) = stepped();
    cache
        .keep(&key(), &image, &changed, &changed)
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
    let workspace = Workspace::new("damaged-large");
    let cache = on_base(&workspace);
    let mut image = Rootfs::new();
    let large: Vec<u8> = (0..5u32 << 20)
        .map(|index| index.to_le_bytes()[1])
        .collect();
    image
        .write("/usr/lib/large", &large, 0o644)
        .expect("written");
    let changed = image.take_changes();
    cache
        .keep(&key(), &image, &changed, &changed)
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
    let workspace = Workspace::new("shared");
    let (image, changed) = stepped();

    on_base(&workspace)
        .keep(&key(), &image, &changed, &changed)
        .expect("kept");

    let mut fresh = Rootfs::new();
    assert!(restored(&on_base(&workspace), &key(), &mut fresh));
    assert_eq!(fresh.entries(), image.entries());
}

#[test]
fn two_steps_are_two_entries_and_neither_answers_for_the_other() {
    let workspace = Workspace::new("distinct");
    let cache = on_base(&workspace);
    let (image, changed) = stepped();

    cache
        .keep(&crate_key(b"one"), &image, &changed, &changed)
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
    let workspace = Workspace::new("dir-to-link");
    let cache = on_base(&workspace);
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
        .keep(&key(), &image, &changed, &changed)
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
    let workspace = Workspace::new("midway");
    let cache = on_base(&workspace);
    let mut image = Rootfs::new();
    image.write("/opt/thing", b"x", 0o644).expect("written");
    image.take_changes();
    image.remove("/opt/thing").expect("removed");
    let changed = image.take_changes();
    cache
        .keep(&key(), &image, &changed, &changed)
        .expect("kept");

    let mut elsewhere = Rootfs::new();
    elsewhere.link("/opt", "/srv").expect("linked");
    let error = cache
        .restore(&key(), &mut elsewhere)
        .expect_err("it stops rather than missing");
    assert!(matches!(error, layer::Error::Midway { .. }), "{error}");
}

#[test]
fn a_step_built_on_one_base_is_not_served_on_another() {
    // Q-078: when Debian rebuilds the base image, every step runs again
    // rather than laying what it did on the old image over the new one.
    let workspace = Workspace::new("other-base");
    let (image, changed) = stepped();
    on_base(&workspace)
        .keep(&key(), &image, &changed, &changed)
        .expect("kept");

    let moved = Cache::at(&workspace.0)
        .expect("the same directory")
        .on(&BASE.replace("aa", "bb"));
    assert!(!restored(&moved, &key(), &mut Rootfs::new()));
    assert!(restored(&on_base(&workspace), &key(), &mut Rootfs::new()));
}

#[test]
fn a_cache_not_told_its_base_keeps_nothing_and_says_so() {
    let workspace = Workspace::new("no-base");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
    let (image, changed) = stepped();

    let why = cache
        .keep(&key(), &image, &changed, &changed)
        .expect_err("refused, and reported");
    assert!(why.contains("base image"), "{why}");
    assert!(!restored(&cache, &key(), &mut Rootfs::new()));
}

/// The one entry in the step store.
fn only_entry(workspace: &Workspace) -> PathBuf {
    let steps = workspace.0.join("steps");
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
fn digest_of(bytes: &[u8]) -> atomos_oci::Digest {
    use std::fmt::Write as _;
    let mut hex = String::new();
    for byte in digest(bytes) {
        let _ = write!(hex, "{byte:02x}");
    }
    atomos_oci::Digest::parse(&format!("sha256:{hex}")).expect("a digest")
}

#[test]
fn a_blob_that_was_kept_comes_back_without_asking_a_registry() {
    // A blob is addressed by the digest of its contents, so there is nothing
    // for a tag to move under and nothing to go stale.
    let workspace = Workspace::new("blob");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
    let bytes = b"a layer of a base image".to_vec();
    let digest = digest_of(&bytes);

    cache.keep_blob(&digest, &bytes).expect("kept");
    assert_eq!(cache.blob(&digest), Some(bytes));
}

#[test]
fn a_blob_that_is_not_what_it_says_it_is_is_not_served() {
    // The whole reason a digest is the key: an entry that was damaged is
    // arbitrary code in the image, and re-hashing it costs a fraction of
    // fetching it again.
    let workspace = Workspace::new("damaged-blob");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
    let digest = digest_of(b"what was asked for");

    let store = Store::open(workspace.0.join("blobs")).expect("the same directory");
    let key = digest.to_string().replace("sha256:", "");
    store.put(&key, b"something else").expect("stored");

    assert_eq!(cache.blob(&digest), None);
}

#[test]
fn a_build_with_no_cache_keeps_no_blobs_and_finds_none() {
    let cache = Cache::none();
    let bytes = b"a layer".to_vec();
    let digest = digest_of(&bytes);

    cache
        .keep_blob(&digest, &bytes)
        .expect("nowhere to keep it");
    assert_eq!(cache.blob(&digest), None);
}

#[test]
fn steps_and_blobs_do_not_share_a_key_space() {
    // Both are sixty-four hexadecimal characters and mean entirely different
    // things; one answering for the other would put a compressed tar where an
    // image's changes should be.
    let workspace = Workspace::new("spaces");
    let cache = on_base(&workspace);

    let (image, changed) = stepped();
    cache
        .keep(&key(), &image, &changed, &changed)
        .expect("kept");

    let collided = atomos_oci::Digest::parse(&format!("sha256:{}", key()))
        .expect("a step key is the same shape as a digest");
    assert_eq!(
        cache.blob(&collided),
        None,
        "a step's key is not a blob's digest, whatever it looks like"
    );
}

// --- the folded base image (Q-076) ---------------------------------------

/// A small stand-in for a folded base image: a directory, a file somebody
/// other than root owns, and a link.
fn folded() -> Rootfs {
    let mut tree = Rootfs::new();
    tree.put(
        "/etc/owned",
        Entry::file("theirs\n", 0o600).owned_by(atomos_modulekit::rootfs::Owner::user(42, 42)),
    )
    .expect("written");
    tree.link("/bin/sh", "/usr/bin/dash").expect("linked");
    tree.take_changes();
    tree
}

const MANIFEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

#[test]
fn a_folded_base_image_comes_back_as_the_same_tree_and_no_step_s_work() {
    let workspace = Workspace::new("base-tree");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
    let tree = folded();

    cache.keep_base_tree(MANIFEST, &tree).expect("kept");
    let back = cache.base_tree(MANIFEST).expect("found again");
    assert_eq!(back.entries(), tree.entries());
    assert!(
        back.changes().is_empty(),
        "the base image is not something the first step did"
    );
}

#[test]
fn another_manifest_is_another_tree() {
    let workspace = Workspace::new("base-tree-other");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
    cache.keep_base_tree(MANIFEST, &folded()).expect("kept");
    assert!(
        cache.base_tree(&MANIFEST.replace("01", "02")).is_none(),
        "a base image that moved is folded again"
    );
}

#[test]
fn a_kept_tree_that_does_not_match_the_hash_noted_for_it_is_folded_again() {
    let workspace = Workspace::new("base-tree-damaged");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
    cache.keep_base_tree(MANIFEST, &folded()).expect("kept");

    // The one entry in the step store, with its last byte changed: what a
    // damaged disk or a half-finished copy leaves.
    let entry = only_entry(&workspace);
    let mut bytes = fs::read(&entry).expect("readable");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&entry, bytes).expect("written back");

    assert!(cache.base_tree(MANIFEST).is_none());
}

#[test]
fn an_entry_under_a_name_that_is_not_its_own_is_a_miss() {
    // Two results, each whole and each sealed, swapped on the disk: what a
    // writer that took the wrong file would leave. Neither is served under
    // the other's name.
    let workspace = Workspace::new("swapped");
    let cache = Cache::at(&workspace.0).expect("a usable cache").on(BASE);
    let (image, changed) = stepped();
    let (one, other) = (crate_key(b"one step"), crate_key(b"another step"));
    cache.keep(&one, &image, &changed, &changed).expect("kept");
    cache
        .keep(&other, &image, &changed, &changed)
        .expect("kept");

    let steps = workspace.0.join("steps");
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
fn a_kept_tree_that_could_not_have_been_folded_is_folded_again() {
    // Each of these passes the hash noted for it -- it was kept that way -- and
    // each is a tree no fold produces: a hard link to nothing, and a file
    // where a directory has to be. A fresh fold refuses both, so a kept one is
    // not let in by a door the fold does not use.
    for (path, entry, beside) in [
        (
            "/usr/bin/sh",
            Entry {
                content: Content::HardLink("/usr/bin/dash".to_owned()),
                ..Entry::file("", 0o755)
            },
            None,
        ),
        (
            "/etc/passwd/shadow",
            Entry::file("root:!:1::::::\n", 0o600),
            Some((
                "/etc/passwd",
                Entry::file("root:x:0:0::/root:/bin/sh\n", 0o644),
            )),
        ),
    ] {
        let workspace = Workspace::new("base-tree-unfoldable");
        let cache = Cache::at(&workspace.0).expect("a usable cache");
        let mut tree = Rootfs::new();
        if let Some((above, file)) = beside {
            tree.restore(above, file).expect("restored");
        }
        tree.restore(path, entry)
            .expect("restore asks only whether a path is one");
        cache.keep_base_tree(MANIFEST, &tree).expect("kept");

        assert!(cache.base_tree(MANIFEST).is_none(), "{path} came back");
    }
}

#[test]
fn where_a_registry_hands_out_tokens_is_kept_per_repository() {
    let workspace = Workspace::new("token-source");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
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
        Cache::fresh(&workspace.0)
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

#[test]
fn a_build_with_no_cache_keeps_no_base_tree() {
    let cache = Cache::none();
    cache
        .keep_base_tree(MANIFEST, &folded())
        .expect("nowhere to keep it");
    assert!(cache.base_tree(MANIFEST).is_none());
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
fn a_fresh_build_keeps_what_it_makes_and_hands_out_nothing() {
    // `--fresh` distrusts what is stored; it does not stop storing, so the
    // build after it is warm again.
    let workspace = Workspace::new("fresh");
    let fresh = Cache::fresh(&workspace.0).expect("a usable cache").on(BASE);
    let (image, changed) = stepped();
    fresh
        .keep(&key(), &image, &changed, &changed)
        .expect("kept");
    let bytes = b"a layer of a base image".to_vec();
    let digest = digest_of(&bytes);
    fresh.keep_blob(&digest, &bytes).expect("kept");
    fresh.keep_base_tree(MANIFEST, &folded()).expect("kept");
    let answer = atomos_engine::store::Remembered {
        state: [7; 32],
        since: std::time::UNIX_EPOCH,
        indexes: Vec::new(),
    };
    fresh.remember("the archive", &answer).expect("kept");
    fresh.keep_rescue_shell("ab", b"a shell").expect("kept");

    assert!(
        !restored(&fresh, &key(), &mut Rootfs::new()),
        "no step's result"
    );
    assert_eq!(fresh.blob(&digest), None, "no blob");
    assert!(fresh.base_tree(MANIFEST).is_none(), "no folded base image");
    assert_eq!(
        fresh.remembered("the archive"),
        None,
        "no remembered answer"
    );
    assert_eq!(fresh.rescue_shell("ab"), None, "no rescue shell");

    let next = on_base(&workspace);
    assert!(restored(&next, &key(), &mut Rootfs::new()));
    assert_eq!(next.blob(&digest), Some(bytes));
    assert!(next.base_tree(MANIFEST).is_some());
    assert_eq!(next.remembered("the archive"), Some(answer));
    assert_eq!(next.rescue_shell("ab"), Some(b"a shell".to_vec()));
    assert_eq!(
        next.rescue_shell("cd"),
        None,
        "kept under its package's hash"
    );
    // And a build with no cache keeps nothing and says nothing went wrong.
    Cache::none()
        .keep_rescue_shell("ab", b"a shell")
        .expect("nowhere to keep it");
    assert_eq!(Cache::none().rescue_shell("ab"), None);
}

// --- compressed blocks (Q-028) -------------------------------------------

/// A compressor that counts how often it is asked, so that a test can tell a
/// block that was found from one that was compressed again.
#[derive(Default)]
struct Counting(std::sync::atomic::AtomicUsize);

impl atomos_image::squashfs::Compressor for Counting {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, String> {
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
    let workspace = Workspace::new("blocks");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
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
    let workspace = Workspace::new("blocks-fresh");
    let counting = Counting::default();

    let fresh = Cache::fresh(&workspace.0).expect("a usable cache");
    let first = fresh.remembering(&counting, "test".to_owned());
    first.compress(b"a block").expect("compressed");
    first.compress(b"a block").expect("compressed again");
    assert_eq!(asked(&counting), 2, "a fresh build trusts nothing it finds");
    first.finish().expect("kept");

    let warm = Cache::at(&workspace.0).expect("the same cache");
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
    let workspace = Workspace::new("blocks-damaged");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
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
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = Workspace::new("blocks-unkept");
    let cache = Cache::at(&workspace.0).expect("a usable cache");
    let steps = workspace.0.join("steps");
    fs::set_permissions(&steps, fs::Permissions::from_mode(0o500)).expect("read-only");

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
    let said = remembering.finish().expect_err("said");
    fs::set_permissions(&steps, fs::Permissions::from_mode(0o700)).expect("writable again");
    assert!(said.contains("1 compressed block"), "{said}");
}

// --- a result that cannot go back, in a build ---------------------------

/// A module whose step writes one file.
struct Writes;

impl atomos_modulekit::Module for Writes {
    fn id(&self) -> &'static str {
        "writes"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        false
    }
    fn steps(
        &self,
        _: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<atomos_modulekit::Step>, atomos_modulekit::Error> {
        Ok(vec![atomos_modulekit::Step::new(
            "writes",
            "write a file",
            atomos_modulekit::Limit::minutes(1),
        )])
    }
    fn run(
        &self,
        _: &atomos_modulekit::Step,
        build: &mut atomos_modulekit::Build<'_>,
    ) -> Result<(), atomos_modulekit::Error> {
        build
            .image
            .write("/etc/written", b"x", 0o644)
            .map_err(|source| atomos_modulekit::Error::tree("writes", "writing", source))
    }
}

#[test]
fn a_build_whose_cached_step_cannot_go_back_stops_and_says_which_step() {
    use atomos_engine::{plan, run};

    let workspace = Workspace::new("midway-build");
    let cache = on_base(&workspace);
    let mut registry = atomos_modulekit::Registry::new();
    registry.add(Box::new(Writes)).expect("registers");
    let config = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");

    // What the step is kept as: a file under /opt removed. Put back into an
    // image where /opt is a link, it stops at the removal.
    let mut kept = Rootfs::new();
    kept.write("/opt/thing", b"x", 0o644).expect("written");
    kept.take_changes();
    kept.remove("/opt/thing").expect("removed");
    let changed = kept.take_changes();
    cache
        .keep(&plan.steps[0].key, &kept, &changed, &changed)
        .expect("kept");

    let mut image = Rootfs::new();
    image.link("/opt", "/srv").expect("linked");
    let error = run::run(
        &plan,
        &registry,
        &mut image,
        &atomos_modulekit::Sources::new("/nonexistent"),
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
    let chain = atomos_modulekit::said(&error);
    assert_eq!(chain.matches("write a file").count(), 1, "{chain}");
}

#[test]
fn an_entry_that_is_sealed_and_not_a_layer_is_a_miss() {
    // Its hash matches, so nothing changed on the disk -- and what was kept is
    // not something this version reads, which is a step that runs.
    let workspace = Workspace::new("foreign");
    let cache = on_base(&workspace);
    let (image, changed) = stepped();
    cache
        .keep(&key(), &image, &changed, &changed)
        .expect("kept");

    // Framed the way the store frames an entry, sealed the way the engine
    // seals one of less than a mebibyte -- the hash of the name it is kept
    // under, its length, and its one piece's hash: only what is inside is
    // foreign. The store keeps a name as a directory of its first two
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
    let length = (foreign.len() as u64).to_le_bytes();
    let named = [&(name.len() as u64).to_le_bytes()[..], name.as_bytes()].concat();
    let mut sealed = digest(&[&named[..], &length[..], &digest(foreign)].concat()).to_vec();
    sealed.extend_from_slice(foreign);
    let mut entry = b"atomosC1".to_vec();
    entry.extend_from_slice(&(sealed.len() as u64).to_le_bytes());
    entry.extend_from_slice(&sealed);
    fs::write(path, entry).expect("written over");

    assert!(!restored(&cache, &key(), &mut Rootfs::new()));
}
