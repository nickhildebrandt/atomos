// SPDX-License-Identifier: Apache-2.0

//! The store, on its own terms.
//!
//! Two properties carry everything: what went in comes back out, and
//! everything else is a miss. The second is the one worth testing hard,
//! because the failure it prevents — serving bytes that are not what the key
//! promised — is silent and produces a wrong image rather than a failed build.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use atomos_cache::usage::{Reference, Usage};
use atomos_cache::{Answer, Error, Store};
use atomos_syscall_process::replacement::{Existing, Name, moved};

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
    assert_eq!(
        store.answered(KEY).expect("readable"),
        Answer::Whole(b"a layer".to_vec())
    );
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
    // Nor beside the entry, in its key's folder, where it was written.
    assert_eq!(
        entries(workspace.path()),
        [workspace.path().join(&KEY[..2]).join(&KEY[2..])]
    );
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
    // Nor beside it, in its key's folder: the directory alone.
    let beside: Vec<_> = fs::read_dir(workspace.path().join(head))
        .expect("the key's folder")
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(beside, [std::ffi::OsString::from(rest)]);
}

// --- everything else is a miss -----------------------------------------

#[test]
fn a_key_that_was_never_stored_is_a_miss() {
    let workspace = Workspace::new("absent");
    assert_eq!(workspace.store().get(KEY).expect("readable"), None);
    assert_eq!(
        workspace.store().answered(KEY).expect("readable"),
        Answer::Absent,
        "a miss of no entry"
    );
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
    assert_eq!(
        store.answered(KEY).expect("readable"),
        Answer::Unreadable,
        "a miss of an entry there that does not read"
    );

    // And one that is ours in every way but the first word: the length it
    // gives is right, so only the magic can say it is not an entry.
    let mut forged = Vec::new();
    forged.extend_from_slice(b"atomos-cachx\n");
    forged.extend_from_slice(&7u64.to_le_bytes());
    forged.extend_from_slice(b"a layer");
    fs::write(&file, &forged).expect("overwrite it");
    assert_eq!(store.get(KEY).expect("readable"), None);
    forged[..13].copy_from_slice(b"atomos-cache\n");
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
    assert_eq!(store.answered(KEY).expect("readable"), Answer::Unreadable);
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
        bytes[13..21].copy_from_slice(&claimed.to_le_bytes());
        fs::write(&file, &bytes).expect("claim more than there is");

        assert_eq!(store.get(KEY).expect("readable"), None, "{claimed}");
    }
}

#[test]
fn an_entry_that_cannot_be_written_says_which_cache() {
    // An entry is written in its key's folder, made in the store as it is
    // first needed. A cache that cannot make it can read but not keep, and
    // that is reported rather than silently doing nothing.
    use std::os::unix::fs::PermissionsExt as _;

    let workspace = Workspace::new("unwritable");
    let store = workspace.store();
    let root = workspace.path();
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes its own workspace to provoke a refusal"
    )]
    fs::set_permissions(root, fs::Permissions::from_mode(0o500)).expect("close it");

    let result = store.put(KEY, b"a layer");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own workspace again for cleanup"
    )]
    fs::set_permissions(root, fs::Permissions::from_mode(0o755)).expect("open it again");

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

// --- what it marks used -----------------------------------------------

#[test]
fn reading_an_entry_is_using_it_and_a_noted_store_notes_it() {
    // "Used" means read as well as written: its time of change says when,
    // and a build's stores note it as the build's.
    let workspace = Workspace::new("used");
    let usage = Usage::new();
    let store = Store::noted(workspace.path(), &usage, "steps").expect("a store");
    store.put(KEY, b"an entry").expect("written");
    let path = workspace.path().join(&KEY[..2]).join(&KEY[2..]);
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_hours(48);
    fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(long_ago))
        .expect("made old");
    assert!(holds(&store, KEY));
    let used = fs::metadata(&path)
        .and_then(|found| found.modified())
        .expect("a time");
    assert!(used > long_ago, "read, and so used now");
    // Read as it comes, the same.
    fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(long_ago))
        .expect("made old");
    assert!(store.reader(KEY).expect("asked").is_some());
    let used = fs::metadata(&path)
        .and_then(|found| found.modified())
        .expect("a time");
    assert!(used > long_ago, "opened to be read, and so used now");
    // A miss is no use, and a store opened plainly notes nothing.
    assert_eq!(store.get(OTHER).expect("asked"), None);
    Store::open(workspace.path())
        .expect("opened")
        .put(OTHER, b"another")
        .expect("written");
    assert_eq!(
        usage.used(),
        [Reference::new("steps", KEY)].into_iter().collect(),
        "what this store served and kept, once"
    );
    let mut writing = store.writing().expect("a writing");
    std::io::Write::write_all(&mut writing, b"as it comes").expect("written");
    writing.keep(OTHER).expect("kept");
    assert!(usage.used().contains(&Reference::new("steps", OTHER)));
}

/// Verifies: REQ-BUILD-743. Technique: partition. Oracle: specification.
///
/// A noted store rebound to a scope's handle, the store it came from, a
/// plain store rebound.
#[test]
fn a_store_noting_through_a_scope_s_handle_notes_what_it_serves_into_that_scope_alone() {
    let workspace = Workspace::new("noting-through");
    let usage = Usage::new();
    let store = Store::noted(workspace.path(), &usage, "steps").expect("a store");
    store.put(KEY, b"an entry").expect("written");
    store.put(OTHER, b"another").expect("written");
    let (mine, theirs) = (usage.scope(), usage.scope());
    let through = store.noting_through(mine.usage());
    assert_eq!(through.path(), store.path(), "the same store");
    assert_eq!(
        through.get(KEY).expect("asked").as_deref(),
        Some(&b"an entry"[..])
    );
    assert_eq!(
        store.get(OTHER).expect("asked").as_deref(),
        Some(&b"another"[..])
    );
    assert_eq!(
        mine.ended(),
        [Reference::new("steps", KEY)].into_iter().collect(),
        "what was served through its handle, as the same place"
    );
    assert_eq!(theirs.ended(), BTreeSet::new(), "nothing of the other's");
    assert_eq!(usage.used().len(), 2, "the build used both");
    let plain = Store::open(workspace.path()).expect("opened");
    let scope = usage.scope();
    assert!(
        plain
            .noting_through(scope.usage())
            .get(KEY)
            .expect("asked")
            .is_some()
    );
    assert_eq!(scope.ended(), BTreeSet::new(), "a store that notes nothing");
}

#[test]
fn a_store_neither_reads_nor_writes_through_a_link() {
    // A store's folder may come from somebody's repository: a link in it --
    // its staging folder, a folder of entries, an entry -- leads nothing of
    // the store elsewhere.
    use std::os::unix::fs::symlink;
    let workspace = Workspace::new("linked");
    let elsewhere = workspace.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("somebody's folder");
    let old = elsewhere.join("old-letter");
    fs::write(&old, "keep me").expect("a file of theirs");

    // Its staging folder a link: no store.
    let staged = workspace.path().join("staged");
    fs::create_dir_all(&staged).expect("a store's folder");
    symlink(&elsewhere, staged.join("staging")).expect("a link");
    let refused = Store::open(&staged).expect_err("no store through a link");
    assert!(
        matches!(refused, Error::Unusable { .. }),
        "{}",
        atomos_error::said(&refused)
    );

    // A folder of entries a link: nothing written there, nothing read.
    let store = workspace.store();
    symlink(&elsewhere, workspace.path().join(&KEY[..2])).expect("a link");
    let refused = store
        .put(KEY, b"through the link")
        .expect_err("not written");
    assert!(
        atomos_error::said(&refused).contains("is a link, and a store writes nothing through one"),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        fs::read_dir(&elsewhere).expect("listed").count(),
        1,
        "nothing made there"
    );
    assert_eq!(store.get(KEY).expect("asked"), None);
    // An entry a link: a miss.
    fs::create_dir_all(workspace.path().join(&OTHER[..2])).expect("a folder of entries");
    symlink(&old, workspace.path().join(&OTHER[..2]).join(&OTHER[2..])).expect("a link");
    assert_eq!(store.get(OTHER).expect("asked"), None);

    // An entry a FIFO -- a stray tool's, a cache half cleaned: a miss at
    // once for every way of reading it, never a read that waits for a
    // writer that never comes (the review of 2026-12-23). Technique: a
    // partition of what lies at an entry's name. Oracle: the four ways a
    // store reads answer within the bound a thread's answer has.
    let piped = Workspace::new("piped");
    fs::create_dir_all(piped.path().join(&KEY[..2])).expect("a folder of entries");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        piped.path().join(&KEY[..2]).join(&KEY[2..]),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a FIFO");
    let reading = piped.store();
    let (said, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let answers = (
            reading.get(KEY).expect("asked"),
            reading.reader(KEY).expect("asked").is_none(),
            reading.held(KEY, |_| true).expect("asked"),
            reading.mark_used(KEY).is_ok(),
        );
        let _ = said.send(answers);
    });
    let answers = heard
        .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
        .expect("every read answered, none waiting on the FIFO");
    assert_eq!(answers, (None, true, None, true));

    // Its staging folder made a link once it is open, and a key's folder
    // one: nothing written through either -- a feed through the one, an
    // entry under a key through the other.
    let turned = Workspace::new("turned");
    let opened = turned.store();
    fs::remove_dir(turned.path().join("staging")).expect("emptied");
    symlink(&elsewhere, turned.path().join("staging")).expect("a link");
    assert!(opened.writing().is_err(), "no feed written through it");
    symlink(&elsewhere, turned.path().join("ee")).expect("a link");
    opened
        .put(&"e".repeat(64), b"through it")
        .expect_err("not written");
    assert!(
        elsewhere.read_dir().expect("there").count() == 1,
        "nothing added there"
    );
}

/// Whether `bytes` are the download `KEY` names: what a reader of the blob
/// store asks of every read.
fn named_by_key(bytes: &[u8]) -> bool {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes)) == KEY_OF_A_DOWNLOAD
}

/// The SHA-256 of [`A_DOWNLOAD`], its key.
const KEY_OF_A_DOWNLOAD: &str = "1941c6543296b90ba278991a896a43d355b8c716bf6540079d45876908e229ab";

/// A download's bytes.
const A_DOWNLOAD: &[u8] = b"a download of known digest";

#[test]
fn a_download_that_holds_is_served_marked_used_and_noted() {
    // Requirement: Q-307, a download checked on every read; decision 0091,
    // a read is a use. Technique: partition, the class of entries that hold.
    // Oracle: the bytes put; the time of change set now; the build's usage.
    assert_eq!(
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(A_DOWNLOAD)),
        KEY_OF_A_DOWNLOAD
    );
    let workspace = Workspace::new("held");
    let usage = Usage::new();
    let store = Store::noted(workspace.path(), &usage, "blobs").expect("a store");
    Store::open(workspace.path())
        .expect("a store")
        .put(KEY_OF_A_DOWNLOAD, A_DOWNLOAD)
        .expect("written");
    let path = workspace
        .path()
        .join(&KEY_OF_A_DOWNLOAD[..2])
        .join(&KEY_OF_A_DOWNLOAD[2..]);
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_hours(48);
    fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(long_ago))
        .expect("made old");

    assert_eq!(
        store
            .held(KEY_OF_A_DOWNLOAD, named_by_key)
            .expect("read")
            .as_deref(),
        Some(A_DOWNLOAD)
    );
    let used = fs::metadata(&path)
        .and_then(|found| found.modified())
        .expect("a time");
    assert!(used > long_ago, "read, and so used now");
    assert_eq!(
        usage.used(),
        [Reference::new("blobs", KEY_OF_A_DOWNLOAD)]
            .into_iter()
            .collect()
    );
}

#[test]
fn a_download_that_does_not_hold_is_taken_away_unnoted_and_what_is_not_an_entry_is_left() {
    // Requirement: Q-307, "kaputte verwerfen und neu laden" (the owner,
    // 2026-12-08); decision 0091, only entries are ever taken. Technique:
    // partition of what a read can find -- an entry whose payload does not
    // hold, one cut short, a file of nobody's, a link. Oracle: the first two
    // are gone and never noted; the last two are where they were.
    let workspace = Workspace::new("broken");
    let usage = Usage::new();
    let store = Store::noted(workspace.path(), &usage, "blobs").expect("a store");
    let path = workspace
        .path()
        .join(&KEY_OF_A_DOWNLOAD[..2])
        .join(&KEY_OF_A_DOWNLOAD[2..]);

    Store::open(workspace.path())
        .expect("a store")
        .put(KEY_OF_A_DOWNLOAD, b"another file under its name")
        .expect("written");
    assert_eq!(
        store.held(KEY_OF_A_DOWNLOAD, named_by_key).expect("read"),
        None
    );
    assert!(!path.exists(), "a payload that does not hold is taken away");

    Store::open(workspace.path())
        .expect("a store")
        .put(KEY_OF_A_DOWNLOAD, A_DOWNLOAD)
        .expect("written");
    let whole = fs::read(&path).expect("the entry");
    fs::write(&path, &whole[..whole.len() - 1]).expect("cut short");
    assert_eq!(
        store.held(KEY_OF_A_DOWNLOAD, named_by_key).expect("read"),
        None
    );
    assert!(!path.exists(), "an entry cut short is taken away");

    fs::write(&path, A_DOWNLOAD).expect("a file of nobody's, without a header");
    assert_eq!(
        store.held(KEY_OF_A_DOWNLOAD, named_by_key).expect("read"),
        None
    );
    assert_eq!(fs::read(&path).expect("left"), A_DOWNLOAD, "not an entry");

    fs::remove_file(&path).expect("removed");
    let theirs = workspace.path().join("theirs");
    fs::write(&theirs, b"keep me").expect("a file of theirs");
    std::os::unix::fs::symlink(&theirs, &path).expect("a link");
    assert_eq!(
        store.held(KEY_OF_A_DOWNLOAD, named_by_key).expect("read"),
        None
    );
    assert!(fs::symlink_metadata(&path).is_ok_and(|found| found.is_symlink()));
    assert_eq!(fs::read(&theirs).expect("left"), b"keep me");

    assert!(usage.used().is_empty(), "nothing broken is a use");
}

#[test]
fn an_entry_marked_used_unread_is_marked_and_noted_and_an_absent_one_is_not() {
    // Requirement: decision 0091, what a build is made of is its root's
    // and used when it is -- an index whose table alone was read.
    // Technique: partition, kept and not kept. Oracle: the time of change
    // set now and the build's usage; nothing noted for what is not there.
    let workspace = Workspace::new("marked");
    let usage = Usage::new();
    let store = Store::noted(workspace.path(), &usage, "blobs").expect("a store");
    store.mark_used(OTHER).expect("nothing to mark");
    assert!(usage.used().is_empty(), "nothing kept, nothing noted");
    Store::open(workspace.path())
        .expect("a store")
        .put(KEY, b"an index")
        .expect("written");
    let path = workspace.path().join(&KEY[..2]).join(&KEY[2..]);
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_hours(48);
    fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(long_ago))
        .expect("made old");
    store.mark_used(KEY).expect("marked");
    let used = fs::metadata(&path)
        .and_then(|found| found.modified())
        .expect("a time");
    assert!(used > long_ago, "marked used now");
    assert_eq!(
        usage.used(),
        [Reference::new("blobs", KEY)].into_iter().collect()
    );
    assert!(matches!(
        store.mark_used("not a key"),
        Err(Error::BadKey { .. })
    ));
}

#[test]
fn a_broken_download_another_writer_has_replaced_since_it_was_read_is_left_whole() {
    // Requirement: decision 0091, an entry is looked at again right before
    // it is taken. Technique: state transition, a writer renaming a whole
    // entry into place between the read and the take. Oracle: the entry
    // the writer put is there afterwards, and served.
    let workspace = Workspace::new("replaced");
    let store = workspace.store();
    store
        .put(KEY_OF_A_DOWNLOAD, b"a broken one")
        .expect("written");
    let other = Workspace::new("replaced-writer");
    let writer = other.store();
    let read = store
        .held(KEY_OF_A_DOWNLOAD, |_| {
            // The other writer's whole entry renamed over the broken one,
            // while this read holds the broken one open.
            writer.put(KEY_OF_A_DOWNLOAD, A_DOWNLOAD).expect("written");
            let from = other
                .path()
                .join(&KEY_OF_A_DOWNLOAD[..2])
                .join(&KEY_OF_A_DOWNLOAD[2..]);
            let to = workspace
                .path()
                .join(&KEY_OF_A_DOWNLOAD[..2])
                .join(&KEY_OF_A_DOWNLOAD[2..]);
            moved(Name::path(&from), Name::path(&to), Existing::Replaced)
                .expect("renamed into place");
            false
        })
        .expect("read");
    assert_eq!(read, None, "what was read did not hold");
    // And one another reader took away first: nothing to take, a miss.
    let path = workspace
        .path()
        .join(&KEY_OF_A_DOWNLOAD[..2])
        .join(&KEY_OF_A_DOWNLOAD[2..]);
    let gone = Workspace::new("taken-away");
    let elsewhere = gone.store();
    elsewhere
        .put(KEY_OF_A_DOWNLOAD, b"broken too")
        .expect("written");
    let taken = elsewhere
        .held(KEY_OF_A_DOWNLOAD, |_| {
            fs::remove_file(
                gone.path()
                    .join(&KEY_OF_A_DOWNLOAD[..2])
                    .join(&KEY_OF_A_DOWNLOAD[2..]),
            )
            .expect("taken away by another");
            false
        })
        .expect("read");
    assert_eq!(taken, None, "nothing to take, a miss and no error");
    assert!(
        !gone
            .path()
            .join(&KEY_OF_A_DOWNLOAD[..2])
            .join(&KEY_OF_A_DOWNLOAD[2..])
            .exists(),
        "still gone: nothing put back in its place"
    );
    assert!(path.exists(), "and the first store's entry untouched");
    assert_eq!(
        store
            .held(KEY_OF_A_DOWNLOAD, named_by_key)
            .expect("read")
            .as_deref(),
        Some(A_DOWNLOAD),
        "the writer's entry stayed"
    );
}

/// Whether something readable is stored under a key -- read, and so used,
/// like any other read.
fn holds(store: &Store, key: &str) -> bool {
    store.get(key).expect("readable").is_some()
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
        atomos_error::said(&refused)
    );
}

/// Verifies: decision 0139 as amended 2027-01-01 (a reader in another
/// process is handed a descriptor, never a path). Technique: scenario (a
/// payload written, read before it is kept, kept, then read by its
/// descriptor at its offset). Oracle: the bytes written, and the file
/// handed open for reading alone.
#[test]
fn a_payload_is_read_before_it_is_kept_and_handed_by_its_file_and_offset() {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::FileExt as _;
    let workspace = Workspace::new("handed");
    let store = workspace.store();
    let mut writing = store.writing().expect("a file to write");
    writing.write_all(b"a feed, as it came").expect("written");
    let mut before = writing.payload().expect("read before it is kept");
    assert_eq!(before.length(), 18);
    let mut read = Vec::new();
    before.read_to_end(&mut read).expect("read");
    assert_eq!(read, b"a feed, as it came");
    writing.keep(KEY).expect("kept");

    let payload = store.reader(KEY).expect("asked").expect("there");
    let (file, offset) = payload.file();
    let handed = std::fs::File::from(file.try_clone_to_owned().expect("a copy"));
    let mut bytes = vec![0; 18];
    handed
        .read_exact_at(&mut bytes, offset)
        .expect("read where it begins");
    assert_eq!(bytes, b"a feed, as it came");
    let refused = std::fs::File::from(file.try_clone_to_owned().expect("a copy"))
        .write_all(b"x")
        .expect_err("open for reading alone");
    assert_eq!(
        refused.raw_os_error(),
        Some(9),
        "EBADF: {}",
        atomos_error::said(&refused)
    );

    // The payload is opened again through the descriptor it is written by,
    // never by a name: whatever is laid in the staging folder -- a folder, a
    // link or another file, under a name the file may have there or any
    // other -- what is read is what was written.
    let mut written = store.writing().expect("a file to write");
    written.write_all(b"the feed").expect("written");
    let staging = workspace.path().join("staging");
    let mut laid = fs::read_dir(&staging)
        .expect("there")
        .map(|entry| entry.expect("an entry").path())
        .collect::<Vec<_>>();
    for path in &laid {
        fs::remove_file(path).expect("taken away");
    }
    laid.extend(["a-folder", "a-link", "another"].map(|name| staging.join(name)));
    for (index, path) in laid.iter().enumerate() {
        match index % 3 {
            0 => fs::create_dir(path).expect("a folder in its place"),
            1 => std::os::unix::fs::symlink("/etc/hostname", path).expect("a link in its place"),
            _ => fs::write(path, b"another").expect("another file in its place"),
        }
    }
    let mut again = Vec::new();
    written
        .payload()
        .expect("opened again by its descriptor")
        .read_to_end(&mut again)
        .expect("read");
    assert_eq!(again, b"the feed");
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the entry it wrote to provoke a miss"
    )]
    fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .expect("closed");
    assert!(
        store.reader(KEY).expect("asked").is_none(),
        "not to be opened"
    );
}
