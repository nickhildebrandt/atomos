// SPDX-License-Identifier: Apache-2.0

//! The store, on its own terms.
//!
//! Two properties carry everything: what went in comes back out, and
//! everything else is a miss. The second is the one worth testing hard,
//! because the failure it prevents — serving bytes that are not what the key
//! promised — is silent and produces a wrong image rather than a failed build.

use std::fs;
use std::path::{Path, PathBuf};

use atomos_cache::{Ceiling, Error, Store};

/// A key the store accepts: hexadecimal, and long enough to split.
const KEY: &str = "cb16c6423edf29077462d490c231880887a7fcc5e0bfe62d7575d11d98af744e";
const OTHER: &str = "820c16b5538a685054dce375d718b7e5fc58827f9050c78aaedeaa27914aa13d";

/// A cache directory of its own per test.
struct Workspace(tempfile::TempDir);

impl Workspace {
    fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("atomos-store-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own"),
        )
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn store(&self) -> Store {
        Store::open(self.path()).expect("a usable cache")
    }
}

/// Every file the store holds, other than its staging directory.
fn entries(root: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(children) = fs::read_dir(&directory) else {
            continue;
        };
        for child in children.flatten() {
            let path = child.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name == "staging") {
                    continue;
                }
                pending.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

// --- what went in ------------------------------------------------------

#[test]
fn what_was_put_under_a_key_comes_back_under_it() {
    let workspace = Workspace::new("roundtrip");
    let store = workspace.store();

    store.put(KEY, b"a layer").expect("it is written");
    assert_eq!(store.get(KEY).expect("readable"), Some(b"a layer".to_vec()));
    assert!(holds(&store, KEY));
}

#[test]
fn an_empty_payload_is_a_payload_rather_than_nothing() {
    // A step that changed nothing has a result, and it is "nothing changed".
    // A store that answered a miss for it would run that step every time.
    let workspace = Workspace::new("empty");
    let store = workspace.store();

    store.put(KEY, b"").expect("it is written");
    assert_eq!(store.get(KEY).expect("readable"), Some(Vec::new()));
}

#[test]
fn a_payload_larger_than_a_buffer_survives_the_trip() {
    let workspace = Workspace::new("large");
    let store = workspace.store();
    let payload: Vec<u8> = (0..4_000_000u32).map(|n| (n % 251) as u8).collect();

    store.put(KEY, &payload).expect("it is written");
    assert_eq!(store.get(KEY).expect("readable"), Some(payload));
}

#[test]
fn a_key_written_twice_keeps_the_last_one() {
    // Two builds that produced the same step differently is not a thing that
    // should happen, and refusing the second would turn it into a failure
    // rather than into the right answer.
    let workspace = Workspace::new("again");
    let store = workspace.store();

    store.put(KEY, b"first").expect("written");
    store.put(KEY, b"second").expect("written again");
    assert_eq!(store.get(KEY).expect("readable"), Some(b"second".to_vec()));
}

#[test]
fn keys_are_spread_rather_than_piled_into_one_directory() {
    // A hundred thousand files in one directory is slow on every filesystem in
    // a different way.
    let workspace = Workspace::new("spread");
    let store = workspace.store();

    store.put(KEY, b"one").expect("written");
    store.put(OTHER, b"two").expect("written");

    let files = entries(workspace.path());
    assert_eq!(files.len(), 2);
    for file in files {
        let parent = file.parent().expect("a directory above it");
        assert_eq!(
            parent.file_name().expect("a name").len(),
            2,
            "spread by the first two characters: {}",
            file.display()
        );
    }
}

#[test]
fn nothing_is_left_behind_in_staging() {
    // A temporary file that survived is a cache that grows without bound in a
    // place nothing ever reads.
    let workspace = Workspace::new("staging");
    let store = workspace.store();
    store.put(KEY, b"a layer").expect("written");

    let staging: Vec<_> = fs::read_dir(workspace.path().join("staging"))
        .expect("the directory is there")
        .flatten()
        .collect();
    assert!(staging.is_empty(), "{staging:?}");
}

#[test]
fn a_temporary_name_another_writer_holds_is_passed_over_not_written_into() {
    // Two builds in two containers sharing one cache can both be process 1,
    // and so name their temporary files alike. Each name this process would
    // try next is taken by "another writer" here: the write still lands, and
    // not one of theirs is touched.
    let workspace = Workspace::new("taken");
    let store = workspace.store();
    let staging = workspace.path().join("staging");
    let theirs: Vec<PathBuf> = (0..512)
        .map(|sequence| staging.join(format!("{}-{sequence}", std::process::id())))
        .collect();
    for path in &theirs {
        fs::write(path, b"another writer's").expect("written");
    }

    store
        .put(KEY, b"a layer")
        .expect("written past the taken names");
    assert_eq!(store.get(KEY).expect("read"), Some(b"a layer".to_vec()));
    for path in &theirs {
        assert_eq!(fs::read(path).expect("still there"), b"another writer's");
    }
}

#[test]
fn a_write_that_fails_halfway_leaves_nothing_in_staging() {
    // The entry's place is taken by a directory with something in it, so the
    // last part of the write -- putting the finished file there -- fails.
    // What had been written so far does not stay behind.
    let workspace = Workspace::new("halfway");
    let store = workspace.store();
    let (head, rest) = KEY.split_at(2);
    let taken = workspace.path().join(head).join(rest);
    fs::create_dir_all(taken.join("inside")).expect("a directory where the entry goes");

    let Err(Error::Unusable { .. }) = store.put(KEY, b"a layer") else {
        panic!("the place was taken");
    };
    let staging: Vec<_> = fs::read_dir(workspace.path().join("staging"))
        .expect("the directory is there")
        .flatten()
        .collect();
    assert!(staging.is_empty(), "{staging:?}");
}

#[test]
fn what_a_crash_left_half_written_goes_when_the_store_is_tidied() {
    // A write that never finished leaves its file in staging, where nothing
    // reads it and the ceiling never counted it. A day old, it is that; a
    // fresh one may be a write another build is in the middle of.
    let workspace = Workspace::new("abandoned");
    let store = workspace.store();
    let staging = workspace.path().join("staging");
    let abandoned = staging.join("4242-0");
    let in_progress = staging.join("4242-1");
    fs::write(&abandoned, b"half a layer").expect("written");
    fs::write(&in_progress, b"half a layer").expect("written");
    fs::File::options()
        .write(true)
        .open(&abandoned)
        .and_then(|file| {
            file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_hours(48))
        })
        .expect("made old");

    // The first write a store is given walks it, whatever it holds.
    store.put(KEY, b"an entry").expect("written");
    assert!(!abandoned.exists(), "the crash's leftover goes");
    assert!(in_progress.exists(), "a write in progress stays");
}

// --- everything else is a miss -----------------------------------------

#[test]
fn a_key_that_was_never_stored_is_a_miss() {
    let workspace = Workspace::new("absent");
    assert_eq!(workspace.store().get(KEY).expect("readable"), None);
    assert!(!holds(&workspace.store(), KEY));
}

#[test]
fn a_file_that_is_not_one_of_ours_is_a_miss_rather_than_a_payload() {
    let workspace = Workspace::new("foreign");
    let store = workspace.store();
    store.put(KEY, b"a layer").expect("written");

    let file = entries(workspace.path()).pop().expect("the entry");
    fs::write(&file, b"something else entirely").expect("overwrite it");
    assert_eq!(store.get(KEY).expect("readable"), None);

    // And one that is ours in every way but the first word: the length it
    // gives is right, so only the magic can say it is not an entry.
    let mut forged = Vec::new();
    forged.extend_from_slice(b"atomosX1");
    forged.extend_from_slice(&7u64.to_le_bytes());
    forged.extend_from_slice(b"a layer");
    fs::write(&file, &forged).expect("overwrite it");
    assert_eq!(store.get(KEY).expect("readable"), None);
    forged[..8].copy_from_slice(b"atomosC1");
    fs::write(&file, &forged).expect("put the magic back");
    assert_eq!(
        store.get(KEY).expect("readable").as_deref(),
        Some(&b"a layer"[..]),
        "the same bytes with the magic are an entry, so the magic is what refused it"
    );
}

#[test]
fn an_entry_that_stops_early_is_a_miss() {
    // What a crash halfway through a write would leave, if a write were not
    // atomic. It is not, and this is the other half of that belt: an entry
    // shorter than it says it is cannot be served.
    let workspace = Workspace::new("truncated");
    let store = workspace.store();
    store
        .put(KEY, b"a long layer that was cut short")
        .expect("written");

    let file = entries(workspace.path()).pop().expect("the entry");
    let whole = fs::read(&file).expect("read it back");
    fs::write(&file, &whole[..whole.len() - 5]).expect("cut it short");

    assert_eq!(store.get(KEY).expect("readable"), None);
}

#[test]
fn a_key_that_is_not_a_name_is_refused_rather_than_resolved() {
    // The only thing standing between a key and the rest of the filesystem.
    let workspace = Workspace::new("keys");
    let store = workspace.store();

    for key in [
        "../../etc/passwd",
        "ab/cd",
        "ab",
        "",
        "zzzz",
        "cb16c6423edf2907/462d490c231880887a7fcc5e0bfe62d7575d11d98af744e",
    ] {
        let Err(Error::BadKey { .. }) = store.get(key) else {
            panic!("{key:?} should not be a key");
        };
        let Err(Error::BadKey { .. }) = store.put(key, b"x") else {
            panic!("{key:?} should not be a key");
        };
    }
}

#[test]
fn a_cache_that_cannot_be_made_says_so_rather_than_pretending() {
    // A build that silently caches nothing looks exactly like one that is slow
    // for a reason nobody can see.
    let workspace = Workspace::new("blocked");
    fs::create_dir_all(workspace.path()).expect("the directory");
    fs::write(workspace.path().join("blocker"), b"x").expect("a file in the way");

    let Err(Error::Unusable { path, .. }) = Store::open(workspace.path().join("blocker/cache"))
    else {
        panic!("a cache underneath a file cannot be opened");
    };
    assert!(path.contains("blocker"), "{path}");
}

#[test]
fn an_entry_that_claims_to_be_enormous_is_a_miss_rather_than_an_allocation() {
    // A length field is a promise about what follows, and believing one that
    // says eleven gigabytes would end the build rather than miss -- or, as
    // Linux promises memory it has not got, not end it until the pages are
    // touched; one that says the most a length can is an allocation nothing
    // makes, believed or not.
    let workspace = Workspace::new("enormous");
    let store = workspace.store();
    store.put(KEY, b"a layer").expect("written");

    let file = entries(workspace.path()).pop().expect("the entry");
    for claimed in [11u64 << 30, u64::MAX] {
        let mut bytes = fs::read(&file).expect("read it back");
        bytes[8..16].copy_from_slice(&claimed.to_le_bytes());
        fs::write(&file, &bytes).expect("claim more than there is");

        assert_eq!(store.get(KEY).expect("readable"), None, "{claimed}");
    }
}

#[test]
fn an_entry_that_cannot_be_written_says_which_cache() {
    // The staging directory is where an entry is whole before it is named.
    // A cache that cannot write there can read but not keep, and that is
    // reported rather than silently doing nothing.
    use std::os::unix::fs::PermissionsExt as _;

    let workspace = Workspace::new("unwritable");
    let store = workspace.store();
    let staging = workspace.path().join("staging");
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o500)).expect("close it");

    let result = store.put(KEY, b"a layer");
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o755)).expect("open it again");

    let Err(Error::Unusable { path, .. }) = result else {
        panic!("a cache that cannot be written says so");
    };
    assert!(path.contains("unwritable"), "{path}");
}

#[test]
fn where_the_cache_is_is_something_a_message_can_say() {
    let workspace = Workspace::new("path");
    assert_eq!(workspace.store().path(), workspace.path());
}

// --- what it throws away ------------------------------------------------

#[test]
fn a_store_that_is_full_throws_away_what_has_gone_longest_unused() {
    // §13: the store is bounded by size, and what goes first is what nobody
    // has wanted for the longest time.
    let workspace = Workspace::new("full");
    let store = Store::with_ceiling(workspace.path(), 3_000).expect("a small cache");

    // Three entries of a thousand bytes each, in order, with enough of a gap
    // that their timestamps differ on any filesystem.
    let keys = [
        KEY,
        OTHER,
        "aa16c6423edf29077462d490c231880887a7fcc5e0bfe62d7575d11d98af744e",
    ];
    for key in keys {
        store.put(key, &vec![b'x'; 1_000]).expect("written");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    // The first one is the one that has gone longest unused.
    assert_eq!(store.get(keys[0]).expect("readable"), None);
    assert!(holds(&store, keys[1]));
    assert!(holds(&store, keys[2]));
}

#[test]
fn stores_under_one_ceiling_throw_away_what_has_gone_longest_unused_in_any() {
    // Q-213: one number for all of a build machine's cache. Two stores and a
    // directory of packages under it: what goes first is the oldest of all,
    // in whichever it is -- and in the directory, only what counts.
    let workspace = Workspace::new("shared");
    let packages = workspace.path().join("packages");
    fs::create_dir_all(packages.join("partial")).expect("a directory of packages");
    let ceiling = Ceiling::new(3_500).counting(&packages, ".deb");
    assert_eq!(ceiling.bytes(), 3_500);
    let steps = Store::within(workspace.path().join("steps"), &ceiling).expect("a store");
    let blobs = Store::within(workspace.path().join("blobs"), &ceiling).expect("another");
    let pause = || std::thread::sleep(std::time::Duration::from_millis(20));
    // Oldest first: a package, an entry of each store. Beside the package,
    // what is not one: a file being written, a lock, a partial download.
    fs::write(packages.join("old_1.0_amd64.deb"), vec![b'p'; 1_000]).expect("a package");
    for (name, size) in [(".fresh.deb.atomos", 5_000), ("lock", 5_000)] {
        fs::write(packages.join(name), vec![b'x'; size]).expect("not a package");
    }
    fs::write(packages.join("partial/half.deb"), vec![b'x'; 5_000]).expect("partial");
    pause();
    steps.put(KEY, &vec![b's'; 1_000]).expect("written");
    pause();
    blobs.put(OTHER, &vec![b'b'; 1_000]).expect("written");
    pause();
    // Over the ceiling: the package goes, which was the oldest, and the rest
    // fits.
    steps
        .put(
            "aa16c6423edf29077462d490c231880887a7fcc5e0bfe62d7575d11d98af744e",
            &vec![b's'; 1_000],
        )
        .expect("written");
    assert!(
        !packages.join("old_1.0_amd64.deb").exists(),
        "the oldest of all"
    );
    assert!(holds(&steps, KEY) && holds(&blobs, OTHER));
    for untouched in [".fresh.deb.atomos", "lock", "partial/half.deb"] {
        assert!(
            packages.join(untouched).exists(),
            "{untouched} is not a package"
        );
    }
    // A place counted twice is counted once.
    let again = ceiling.clone().counting(&packages, ".deb");
    let _ = Store::within(workspace.path().join("steps"), &again).expect("the same store");
    blobs.put(&"b".repeat(64), &[b'b'; 10]).expect("written");
    assert!(
        holds(&steps, KEY),
        "nothing thrown away for being counted twice"
    );
}

#[test]
fn a_full_store_takes_nothing_that_is_not_one_of_its_entries() {
    // A store opened on a folder that holds other things -- a mistyped
    // path, a link somebody left -- throws away only its own entries: by
    // their place, by their header, and never through a link.
    let workspace = Workspace::new("not-ours");
    let elsewhere = workspace.path().join("elsewhere");
    fs::create_dir_all(elsewhere.join("ab")).expect("a folder of somebody's");
    fs::write(elsewhere.join("ab/cdef"), vec![b'x'; 4_000]).expect("theirs, named like one");
    let root = workspace.path().join("store");
    fs::create_dir_all(root.join("notes")).expect("a folder in the store's");
    fs::write(root.join("notes/old.txt"), vec![b'x'; 4_000]).expect("somebody's notes");
    fs::write(root.join("README"), vec![b'x'; 4_000]).expect("a file at the top");
    fs::create_dir_all(root.join("cd")).expect("a folder like the store's");
    fs::write(root.join("cd/0123"), vec![b'x'; 4_000]).expect("named like an entry");
    fs::write(root.join("cd/notes.txt"), vec![b'x'; 4_000]).expect("in its place, not named so");
    std::os::unix::fs::symlink(elsewhere.join("ab"), root.join("ab")).expect("a link");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let store = Store::with_ceiling(&root, 2_000).expect("a small cache");
    store.put(KEY, &vec![b'k'; 1_000]).expect("written");
    std::thread::sleep(std::time::Duration::from_millis(20));
    store.put(OTHER, &vec![b'o'; 1_000]).expect("written");
    // Its own entries were over the ceiling: the oldest of them went, and
    // nothing else.
    assert!(!holds(&store, KEY) && holds(&store, OTHER));
    for theirs in [
        root.join("notes/old.txt"),
        root.join("README"),
        root.join("cd/0123"),
        root.join("cd/notes.txt"),
        elsewhere.join("ab/cdef"),
    ] {
        assert!(theirs.exists(), "{} is not the store's", theirs.display());
    }
}

#[test]
fn what_cannot_be_thrown_away_is_passed_over_for_the_next_oldest() {
    // A package in a directory nobody may change goes on counting, and the
    // store makes its room from what it can take instead.
    use std::os::unix::fs::PermissionsExt;
    let workspace = Workspace::new("kept-back");
    let packages = workspace.path().join("packages");
    fs::create_dir_all(&packages).expect("a directory of packages");
    fs::write(packages.join("old_1.0_amd64.deb"), vec![b'p'; 1_000]).expect("a package");
    fs::set_permissions(&packages, fs::Permissions::from_mode(0o500)).expect("closed");
    let ceiling = Ceiling::new(2_500).counting(&packages, ".deb");
    let store = Store::within(workspace.path().join("steps"), &ceiling).expect("a store");
    std::thread::sleep(std::time::Duration::from_millis(20));
    store.put(KEY, &vec![b's'; 1_000]).expect("written");
    std::thread::sleep(std::time::Duration::from_millis(20));
    store.put(OTHER, &vec![b's'; 1_000]).expect("written");
    let kept = packages.join("old_1.0_amd64.deb").exists();
    fs::set_permissions(&packages, fs::Permissions::from_mode(0o700)).expect("open again");
    assert!(kept, "the package could not go");
    assert!(!holds(&store, KEY) && holds(&store, OTHER));
}

#[test]
fn a_store_neither_reads_nor_writes_nor_tidies_through_a_link() {
    // A store's folder may come from somebody's repository: a link in it --
    // its staging folder, a folder of entries, an entry -- leads nothing of
    // the store elsewhere, and takes nothing away there.
    use std::os::unix::fs::symlink;
    let workspace = Workspace::new("linked");
    let elsewhere = workspace.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("somebody's folder");
    let old = elsewhere.join("old-letter");
    fs::write(&old, "keep me").expect("a file of theirs");
    let day_ago = std::time::SystemTime::now() - std::time::Duration::from_hours(48);
    fs::File::options()
        .write(true)
        .open(&old)
        .and_then(|file| file.set_modified(day_ago))
        .expect("made old");

    // Its staging folder a link: no store.
    let staged = workspace.path().join("staged");
    fs::create_dir_all(&staged).expect("a store's folder");
    symlink(&elsewhere, staged.join("staging")).expect("a link");
    let refused = Store::open(&staged).expect_err("no store through a link");
    assert!(
        matches!(refused, Error::Unusable { .. }),
        "{}",
        atomos_journal::said(&refused)
    );

    // A folder of entries a link: nothing written there, nothing read.
    let store = workspace.store();
    symlink(&elsewhere, workspace.path().join(&KEY[..2])).expect("a link");
    assert!(store.put(KEY, b"through the link").is_err(), "not written");
    assert_eq!(store.get(KEY).expect("asked"), None);
    // An entry a link: a miss.
    fs::create_dir_all(workspace.path().join(&OTHER[..2])).expect("a folder of entries");
    symlink(&old, workspace.path().join(&OTHER[..2]).join(&OTHER[2..])).expect("a link");
    assert_eq!(store.get(OTHER).expect("asked"), None);

    // Its staging folder made a link once it is open: nothing written
    // through it -- and tidying, as a store beside it under one ceiling
    // writes, takes nothing there, however old.
    let tidied = Workspace::new("tidied");
    let ceiling = atomos_cache::Ceiling::new(10);
    let beside = Store::within(tidied.path().join("beside"), &ceiling).expect("a store");
    let turned = Store::within(tidied.path().join("turned"), &ceiling).expect("another");
    fs::remove_dir(tidied.path().join("turned/staging")).expect("emptied");
    symlink(&elsewhere, tidied.path().join("turned/staging")).expect("a link");
    turned
        .put(&"e".repeat(64), b"through it")
        .expect_err("not written");
    beside
        .put(&"f".repeat(64), b"over the ceiling")
        .expect("written, and tidied");
    assert!(
        old.exists(),
        "a file of theirs, a day old, is not abandoned"
    );
    assert!(
        elsewhere.read_dir().expect("there").count() == 1,
        "nothing added there"
    );
}

#[test]
fn a_store_that_was_full_makes_room_rather_than_fitting_just_under() {
    // Trimmed to just under its ceiling, the next entry put it over again,
    // and every entry written into a full cache walked all of it: it is
    // trimmed to a tenth below instead. Each entry is 1,016 bytes with its
    // header, so the tenth is the one over 10,000, and the walk it starts
    // takes two -- one would leave 9,144, not under 9,000.
    let workspace = Workspace::new("room");
    let store = Store::with_ceiling(workspace.path(), 10_000).expect("a small cache");
    let keys: Vec<String> = (1..=11u32).map(|i| format!("{i:064x}")).collect();
    // Of the first `written`, which are gone. Asked oldest first, as reading
    // an entry is using it, and through a handle that never walks.
    let gone = |written: usize| -> Vec<usize> {
        let reader = Store::with_ceiling(workspace.path(), u64::MAX).expect("opened");
        (0..written)
            .filter(|index| !holds(&reader, &keys[*index]))
            .collect()
    };
    for (index, key) in keys.iter().enumerate() {
        store.put(key, &vec![b'x'; 1_000]).expect("written");
        std::thread::sleep(std::time::Duration::from_millis(20));
        if index == 9 {
            assert_eq!(gone(10), [0, 1], "the walk the tenth started");
        }
    }
    assert_eq!(
        gone(keys.len()),
        [0, 1],
        "the two that went longest unused, and room for one more"
    );
}

/// A file in the staging directory a day and more old: what a walk of the
/// store takes away, and so a witness to whether there was one.
fn left_long_ago(workspace: &Workspace) -> PathBuf {
    let leftover = workspace.path().join("staging").join("4242-0");
    fs::write(&leftover, b"half a layer").expect("written");
    fs::File::options()
        .write(true)
        .open(&leftover)
        .and_then(|file| {
            file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_hours(48))
        })
        .expect("made old");
    leftover
}

#[test]
fn a_write_the_store_has_room_for_does_not_walk_it() {
    // A walk reads every entry's metadata, so a write walks the store only
    // when its count says the store may be over: an entry of a hundred bytes
    // is 116 with its header, and three fill 348 to the byte -- full, not
    // over.
    let workspace = Workspace::new("counting");
    let store = Store::with_ceiling(workspace.path(), 348).expect("a small cache");
    store.put("aa01", &[1u8; 100]).expect("written");
    let leftover = left_long_ago(&workspace);
    store.put("aa02", &[1u8; 100]).expect("written");
    store.put("aa03", &[1u8; 100]).expect("written");
    assert!(leftover.exists(), "a write walked a store it fitted in");

    // One byte more is over, and walked.
    store.put("aa04", &[1u8; 1]).expect("written");
    assert!(
        !leftover.exists(),
        "the write that went over walked nothing"
    );
}

#[test]
fn a_store_exactly_full_keeps_everything() {
    // The ceiling is what the store may hold, so holding exactly that is not
    // over it: a walk that finds 348 bytes under a ceiling of 348 throws
    // nothing away. A handle's first write walks, whatever it holds.
    let workspace = Workspace::new("exactly-full");
    let keys = ["aa01", "aa02", "aa03"];
    let store = Store::with_ceiling(workspace.path(), 348).expect("a small cache");
    for key in keys {
        store.put(key, &[1u8; 100]).expect("written");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let again = Store::with_ceiling(workspace.path(), 348).expect("opened again");
    again.put(keys[2], &[2u8; 100]).expect("written again");
    for key in keys {
        assert!(holds(&again, key), "{key} was thrown away");
    }
}

#[test]
fn reading_an_entry_is_using_it() {
    // "Used" means read as well as written, or a cache would throw away the
    // thing every build wants and keep the one nothing has asked for since.
    let workspace = Workspace::new("touched");
    let store = Store::with_ceiling(workspace.path(), 3_000).expect("a small cache");
    let keys = [
        KEY,
        OTHER,
        "aa16c6423edf29077462d490c231880887a7fcc5e0bfe62d7575d11d98af744e",
    ];

    store.put(keys[0], &vec![b'x'; 1_000]).expect("written");
    std::thread::sleep(std::time::Duration::from_millis(20));
    store.put(keys[1], &vec![b'x'; 1_000]).expect("written");
    std::thread::sleep(std::time::Duration::from_millis(20));

    // The oldest is read, which makes the other one the oldest.
    assert!(holds(&store, keys[0]));
    std::thread::sleep(std::time::Duration::from_millis(20));

    store.put(keys[2], &vec![b'x'; 1_000]).expect("written");
    assert!(
        holds(&store, keys[0]),
        "the one that was read is still here"
    );
    assert_eq!(
        store.get(keys[1]).expect("readable"),
        None,
        "and the one nothing asked for is not"
    );
}

#[test]
fn an_entry_larger_than_the_whole_ceiling_does_not_stay() {
    // Tidying happens after the write and takes what has gone longest unused
    // first, so the entry just written is the last to go: it never pushes
    // itself out -- unless it alone is larger than everything the store may
    // keep, and then the write succeeds and the entry is gone again.
    let workspace = Workspace::new("oversized");
    let store = Store::with_ceiling(workspace.path(), 100).expect("a tiny cache");

    store.put(KEY, &vec![b'x'; 1_000]).expect("written");
    assert_eq!(
        store.get(KEY).expect("readable"),
        None,
        "and then it is gone, because it does not fit"
    );
}

/// Whether something readable is stored under a key -- read, and so used,
/// like any other read.
fn holds(store: &Store, key: &str) -> bool {
    store.get(key).expect("readable").is_some()
}

#[test]
fn the_ceiling_holds_across_writes_the_store_only_counts() {
    // The store is walked when a write may take it past its ceiling, not on
    // every write: each of these is 46 bytes with its header, so the first
    // fits, and each after it would not without one going.
    let workspace = Workspace::new("counted");
    let store = Store::with_ceiling(workspace.path(), 64).expect("opened");
    for key in ["aa01", "aa02", "aa03"] {
        store.put(key, &[1u8; 30]).expect("written");
        // Apart in time, so that which is oldest is not a tie.
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let left: Vec<&str> = ["aa01", "aa02", "aa03"]
        .into_iter()
        .filter(|key| holds(&store, key))
        .collect();
    assert_eq!(left, ["aa03"], "only what fits, and the newest");
}

#[test]
fn an_entry_written_as_it_comes_is_kept_under_the_key_named_at_its_end() {
    use std::io::Write as _;
    // A feed of hundreds of megabytes arrives in pieces, and its key -- its
    // digest -- is known only once it is whole.
    let workspace = Workspace::new("writing");
    let store = workspace.store();
    let mut writing = store.writing().expect("a file to write");
    writing.write_all(b"a feed, ").expect("written");
    writing.write_all(b"as it arrives").expect("written");
    writing.flush().expect("flushed");
    assert_eq!(writing.length(), 21);
    assert_eq!(store.get(KEY).expect("asked"), None, "not kept yet");
    writing.keep(KEY).expect("kept");
    assert_eq!(
        store.get(KEY).expect("read"),
        Some(b"a feed, as it arrives".to_vec())
    );
    let staging = workspace.path().join("staging");
    assert_eq!(fs::read_dir(&staging).expect("there").count(), 0);

    // One dropped before it is kept leaves nothing; one kept under a key
    // that is no name is refused, and leaves nothing either.
    let mut dropped = store.writing().expect("a file to write");
    dropped.write_all(b"cut short").expect("written");
    drop(dropped);
    let refused = store.writing().expect("a file").keep("../x");
    assert!(matches!(refused, Err(Error::BadKey { .. })), "{refused:?}");
    assert_eq!(fs::read_dir(&staging).expect("there").count(), 0);

    // Its folder of entries a link: refused, and nothing written there.
    let elsewhere = workspace.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("somebody's folder");
    std::os::unix::fs::symlink(&elsewhere, workspace.path().join(&OTHER[..2])).expect("a link");
    let linked = store.writing().expect("a file").keep(OTHER);
    assert!(matches!(linked, Err(Error::Unusable { .. })), "{linked:?}");
    assert_eq!(fs::read_dir(&elsewhere).expect("there").count(), 0);

    // Its staging folder a link once the store is open: no file to write.
    fs::remove_dir(&staging).expect("emptied");
    std::os::unix::fs::symlink(&elsewhere, &staging).expect("a link");
    let refused = store.writing().expect_err("not through a link");
    assert!(
        refused.to_string().starts_with("the cache at "),
        "{}",
        atomos_journal::said(&refused)
    );
}

#[test]
fn a_payload_is_read_and_sought_within_itself_alone() {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let workspace = Workspace::new("payload");
    let store = workspace.store();
    store.put(KEY, b"0123456789").expect("written");
    let mut payload = store.reader(KEY).expect("asked").expect("there");
    assert_eq!(payload.length(), 10);
    let mut start = [0u8; 4];
    payload.read_exact(&mut start).expect("read");
    assert_eq!(&start, b"0123");
    assert_eq!(payload.seek(SeekFrom::End(-3)).expect("sought"), 7);
    let mut rest = Vec::new();
    payload.read_to_end(&mut rest).expect("read");
    assert_eq!(rest, b"789", "nothing past its length");
    assert_eq!(payload.seek(SeekFrom::Current(-5)).expect("sought"), 5);
    assert_eq!(payload.seek(SeekFrom::Start(1)).expect("sought"), 1);
    let mut one = [0u8; 1];
    payload.read_exact(&mut one).expect("read");
    assert_eq!(&one, b"1", "the header is no part of it");
    for before in [SeekFrom::Current(-3), SeekFrom::End(-11)] {
        let refused = payload.seek(before).expect_err("before its start");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
    }
    let refused = payload
        .seek(SeekFrom::Start(u64::MAX))
        .expect_err("past what a file holds");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);

    // A miss is a miss, as for `get`: nothing there, not one of ours, a
    // link; a key that is no name is refused.
    assert!(store.reader(OTHER).expect("asked").is_none());
    let (head, rest) = OTHER.split_at(2);
    fs::create_dir_all(workspace.path().join(head)).expect("a folder of entries");
    fs::write(workspace.path().join(head).join(rest), b"not ours").expect("written");
    assert!(store.reader(OTHER).expect("asked").is_none());
    std::os::unix::fs::symlink(
        workspace.path().join(&KEY[..2]).join(&KEY[2..]),
        workspace.path().join("ab"),
    )
    .expect("a link");
    let linked = format!("ab{}", &KEY[2..]);
    assert!(store.reader(&linked).expect("asked").is_none());
    std::os::unix::fs::symlink(
        workspace.path().join(&KEY[..2]),
        workspace.path().join("cd"),
    )
    .expect("a folder linked");
    assert!(
        store
            .reader(&format!("cd{}", &KEY[2..]))
            .expect("asked")
            .is_none()
    );
    assert!(matches!(store.reader("../x"), Err(Error::BadKey { .. })));
    fs::remove_file(workspace.path().join(head).join(rest)).expect("removed");
    fs::create_dir(workspace.path().join(head).join(rest)).expect("a folder in its place");
    assert!(store.reader(OTHER).expect("asked").is_none(), "no file");

    // One this user may not open is a miss too.
    let entry = workspace.path().join(&KEY[..2]).join(&KEY[2..]);
    fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .expect("closed");
    assert!(
        store.reader(KEY).expect("asked").is_none(),
        "not to be opened"
    );
}

#[test]
fn a_store_another_process_writes_is_weighed_under_the_same_ceiling() {
    // The vulnerability scan's feeds are kept by `atomos scan`, beside the
    // build's results: a build's tidying weighs them too, though it never
    // opens their store.
    let workspace = Workspace::new("storing");
    let other = workspace.path().join("scan");
    Store::open(&other)
        .expect("the other store")
        .put(KEY, &[1u8; 40])
        .expect("written");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let ceiling = Ceiling::new(64).storing(&other);
    let store = Store::within(workspace.path().join("steps"), &ceiling).expect("a store");
    store.put(OTHER, &[2u8; 30]).expect("written");
    assert!(
        Store::open(&other)
            .expect("reopened")
            .get(KEY)
            .expect("asked")
            .is_none(),
        "the oldest of either went"
    );
    assert!(holds(&store, OTHER));
}
