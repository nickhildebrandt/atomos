// SPDX-License-Identifier: Apache-2.0

//! The person's search's index following the feed this service relays:
//! names made, renamed and removed, directories moved before they were
//! walked, cache tags written and taken away, and events lost -- from a
//! fanotify(7) group relayed as the service relays it, here one that
//! marks the test's directories one by one, which any user may make, where
//! the service's marks the home's whole file system (tests/namespaced.rs
//! marks a home and a dataset beneath it as the service does, and the VM
//! tier claims the whole file system's mark). The search is this
//! program's consumer, a development dependency of its tests alone: its
//! own build links nothing of this program (§5d rule 4).

mod common;

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

use atomos_search::exclusion::CACHE_SIGNATURE;
use atomos_search::home::Home;
use atomos_search::index::Index;
use atomos_search::names::{Kind, Names, ROOT};
use atomos_search::store;
use atomos_search_feed::Error;
use atomos_search_feed_interface::client::Feed;
use atomos_search_feed_interface::{EVENTS, REPORTS};
use atomos_syscall::fs::fanotify::{self, InitFlags, MarkFlags};
use atomos_syscall_process::replacement::{self, Existing, Name};

use common::opened;

/// A feed relayed on a thread of its own, from a group as the service's.
struct Relayed {
    /// The feed, as the person's service reads it.
    feed: Feed,
    /// The relay, and what it made of the feed.
    relay: JoinHandle<Result<(), Error>>,
}

/// A group as the service's that marks `directories`, not yet relayed: what
/// happens in them is queued in the kernel alone.
fn marking(directories: &[&Path]) -> Arc<OwnedFd> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a group as the feed's service makes, the feed's own test (decision 0205, ci/owners.tsv)"
    )]
    let group = fanotify::init(InitFlags::NONBLOCK | REPORTS).expect("a group");
    for directory in directories {
        fanotify::mark(&group, MarkFlags::ADD, EVENTS, opened(directory)).expect("marked");
    }
    Arc::new(group)
}

impl Relayed {
    /// A group that marks `directories`, relayed.
    fn new(directories: &[&Path]) -> Self {
        Self::relaying(marking(directories))
    }

    /// The events of `group` relayed.
    fn relaying(group: Arc<OwnedFd>) -> Self {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let relay =
            std::thread::spawn(move || atomos_search_feed::service::relay(&*group, &theirs, &[]));
        Self {
            feed: Feed::new(ours),
            relay,
        }
    }

    /// The feed ended, and what the relay made of it.
    fn end(self) -> Result<(), Error> {
        drop(self.feed);
        self.relay.join().expect("the relay ran")
    }
}

/// Every path the index holds, with its kind.
fn held(names: &Names) -> Vec<(String, Kind)> {
    names
        .in_order()
        .map(|node| {
            let path = String::from_utf8_lossy(&names.path(node)).into_owned();
            (path, names.kind(node).expect("held"))
        })
        .collect()
}

/// Every path the index holds.
fn paths(names: &Names) -> Vec<String> {
    held(names).into_iter().map(|(path, _)| path).collect()
}

/// What `typed` finds, as paths.
fn found(index: &Index, typed: &str) -> Vec<String> {
    index
        .search(typed, 50)
        .into_iter()
        .map(|hit| String::from_utf8_lossy(&hit.path).into_owned())
        .collect()
}

/// `from` under `home` moved to `to`, a name nothing holds, as a person
/// renames a file or a directory.
fn moved(home: &Path, from: &str, to: &str) {
    replacement::moved(
        Name::path(&home.join(from)),
        Name::path(&home.join(to)),
        Existing::Refused,
    )
    .expect("renamed");
}

#[test]
fn the_index_follows_names_made_renamed_and_removed() {
    let home = tempfile::tempdir().expect("a home");
    let root = home.path();
    fs::create_dir(root.join("Documents")).expect("made");
    fs::write(root.join("Documents/draft.txt"), b"").expect("written");
    // The feed first, then the walk, as a session starts.
    let mut relayed = Relayed::new(&[root, &root.join("Documents")]);
    // A change the walk sees as well as the feed.
    fs::write(root.join("seen.txt"), b"").expect("written");
    let mut index = Index::new(Home::new(opened(root)), Names::new(), 2);
    index.rescan();
    assert_eq!(
        paths(index.names()),
        ["Documents", "Documents/draft.txt", "seen.txt"]
    );
    // A file, a directory with what was made in it before its handle was
    // known, a rename across directories, a removal.
    fs::write(root.join("Na\u{ef}ve notes.md"), b"").expect("written");
    fs::create_dir_all(root.join("Projects/atlas")).expect("made");
    fs::write(root.join("Projects/atlas/map.svg"), b"").expect("written");
    moved(root, "Documents/draft.txt", "final.txt");
    fs::remove_file(root.join("seen.txt")).expect("removed");
    fs::create_dir(root.join(".git")).expect("made");
    let followed = index.follow(&mut relayed.feed).expect("followed");
    // Six events, the rename one (`FAN_RENAME`); five where the kernel
    // merged seen.txt's making and removal, both still waiting when the
    // second came -- the relay passes events on as they come, so which is
    // timing (measured: 109 and 91 of 200).
    assert!(matches!(followed.events, 5 | 6), "{followed:?}");
    assert_eq!(followed.walked, 1);
    assert!(!followed.lost);
    // A name left out is held closed, without what lies beneath it.
    assert_eq!(
        paths(index.names()),
        [
            ".git",
            "Documents",
            "Na\u{ef}ve notes.md",
            "Projects",
            "Projects/atlas",
            "Projects/atlas/map.svg",
            "final.txt",
        ]
    );
    assert_eq!(found(&index, "naive"), ["Na\u{ef}ve notes.md"]);
    // Every word in the name, in any order; a directory's name is no part
    // of it.
    assert_eq!(found(&index, "svg map"), ["Projects/atlas/map.svg"]);
    assert_eq!(found(&index, "atlas map"), [] as [&str; 0]);
    assert_eq!(found(&index, " "), [] as [&str; 0]);
    // Nothing waits: nothing changes.
    let before = store::written(index.names());
    assert_eq!(index.follow(&mut relayed.feed).expect("followed").events, 0);
    assert_eq!(store::written(index.names()), before);
    relayed.end().expect("ended");
}

#[test]
fn names_made_removed_and_made_again_are_what_the_file_system_has_now() {
    let home = tempfile::tempdir().expect("a home");
    let root = home.path();
    fs::create_dir(root.join("moved")).expect("made");
    fs::write(root.join("replaced.txt"), b"").expect("written");
    let mut relayed = Relayed::new(&[root, &root.join("moved")]);
    let mut index = Index::new(Home::new(opened(root)), Names::new(), 2);
    index.rescan();
    // Removed and made again; made and removed; made, removed and made in
    // a directory moved after; a name made, moved away and made again, and
    // one moved away, made and moved away again -- whose events the kernel
    // may merge ahead of the rename between them, wherever they still wait.
    fs::remove_file(root.join("replaced.txt")).expect("removed");
    fs::write(root.join("replaced.txt"), b"").expect("written");
    fs::write(root.join("brief.txt"), b"").expect("written");
    fs::remove_file(root.join("brief.txt")).expect("removed");
    fs::write(root.join("moved/inner"), b"").expect("written");
    fs::remove_file(root.join("moved/inner")).expect("removed");
    fs::write(root.join("moved/inner"), b"").expect("written");
    moved(root, "moved", "there");
    fs::write(root.join("x"), b"").expect("written");
    moved(root, "x", "y");
    fs::write(root.join("x"), b"").expect("written");
    fs::write(root.join("t"), b"").expect("written");
    moved(root, "t", "f");
    fs::write(root.join("t"), b"").expect("written");
    // Over the one moved there before.
    replacement::moved(
        Name::path(&root.join("t")),
        Name::path(&root.join("f")),
        Existing::Replaced,
    )
    .expect("renamed");
    index.follow(&mut relayed.feed).expect("followed");
    assert_eq!(
        paths(index.names()),
        ["f", "replaced.txt", "there", "there/inner", "x", "y"]
    );
    relayed.end().expect("ended");
}

#[test]
fn a_directory_moved_before_it_was_walked_is_walked_where_it_went() {
    let home = tempfile::tempdir().expect("a home");
    let root = home.path();
    let mut relayed = Relayed::new(&[root]);
    let mut index = Index::new(Home::new(opened(root)), Names::new(), 2);
    index.rescan();
    // Made, filled and moved; made, moved and made again.
    fs::create_dir(root.join("tmp")).expect("made");
    fs::write(root.join("tmp/kept"), b"").expect("written");
    moved(root, "tmp", "final");
    fs::create_dir(root.join("a")).expect("made");
    fs::write(root.join("a/first"), b"").expect("written");
    moved(root, "a", "b");
    fs::create_dir(root.join("a")).expect("made");
    fs::write(root.join("a/second"), b"").expect("written");
    index.follow(&mut relayed.feed).expect("followed");
    assert_eq!(
        paths(index.names()),
        ["a", "a/second", "b", "b/first", "final", "final/kept"]
    );
    relayed.end().expect("ended");
}

#[test]
fn a_directory_whose_path_leads_elsewhere_keeps_what_it_held_until_its_move_is_told() {
    let home = tempfile::tempdir().expect("a home");
    let root = home.path();
    fs::create_dir_all(root.join("outer/inner")).expect("made");
    fs::write(root.join("outer/inner/kept"), b"").expect("written");
    // Only `inner` is marked: its parent's rename is told to nobody.
    let mut relayed = Relayed::new(&[&root.join("outer/inner")]);
    let mut index = Index::new(Home::new(opened(root)), Names::new(), 1);
    index.rescan();
    moved(root, "outer", "away");
    fs::write(root.join("away/inner/new"), b"").expect("written");
    index.follow(&mut relayed.feed).expect("followed");
    // The name made in it is held; what it held is kept.
    assert_eq!(
        paths(index.names()),
        [
            "outer",
            "outer/inner",
            "outer/inner/kept",
            "outer/inner/new"
        ]
    );
    relayed.end().expect("ended");
}

#[test]
fn a_cache_tagged_or_untagged_is_closed_or_opened() {
    let home = tempfile::tempdir().expect("a home");
    let root = home.path();
    fs::create_dir_all(root.join("build/out")).expect("made");
    let mut relayed = Relayed::new(&[root, &root.join("build")]);
    let mut index = Index::new(Home::new(opened(root)), Names::new(), 2);
    index.rescan();
    assert_eq!(paths(index.names()), ["build", "build/out"]);
    fs::write(root.join("build/CACHEDIR.TAG"), CACHE_SIGNATURE).expect("tagged");
    let followed = index.follow(&mut relayed.feed).expect("followed");
    assert_eq!(followed.walked, 1);
    assert_eq!(held(index.names()), [("build".to_owned(), Kind::Closed)]);
    fs::remove_file(root.join("build/CACHEDIR.TAG")).expect("untagged");
    index.follow(&mut relayed.feed).expect("followed");
    assert_eq!(
        held(index.names()),
        [
            ("build".to_owned(), Kind::Directory),
            ("build/out".to_owned(), Kind::Directory)
        ]
    );
    relayed.end().expect("ended");
}

#[test]
fn a_cache_tag_written_after_it_was_made_closes_its_directory_at_the_next_following() {
    let home = tempfile::tempdir().expect("a home");
    let root = home.path();
    for directory in [
        "late/out",
        "bogus",
        "gone",
        "hidden/inner",
        "hidden/swapped",
    ] {
        fs::create_dir_all(root.join(directory)).expect("made");
    }
    for directory in ["late", "bogus", "gone", "hidden/inner", "hidden/swapped"] {
        fs::write(root.join(directory).join("CACHEDIR.TAG"), b"").expect("made");
    }
    let mut relayed = Relayed::new(&[root]);
    let mut index = Index::new(Home::new(opened(root)), Names::new(), 2);
    assert_eq!(index.rescan().unsigned.len(), 5);
    fs::write(root.join("late/CACHEDIR.TAG"), CACHE_SIGNATURE).expect("signed");
    fs::remove_file(root.join("gone/CACHEDIR.TAG")).expect("removed");
    // Moved, and swapped for another, where no mark tells it.
    moved(root, "hidden/inner", "hidden/elsewhere");
    fs::remove_file(root.join("hidden/swapped/CACHEDIR.TAG")).expect("removed");
    fs::remove_dir(root.join("hidden/swapped")).expect("removed");
    fs::create_dir(root.join("hidden/swapped")).expect("made");
    fs::write(root.join("hidden/swapped/CACHEDIR.TAG"), CACHE_SIGNATURE).expect("signed");
    index.follow(&mut relayed.feed).expect("followed");
    let kind = |index: &Index, path: &str| {
        let names = index.names();
        let node = path.split('/').fold(ROOT, |at, part| {
            names.child(at, part.as_bytes()).expect(path)
        });
        names.kind(node)
    };
    assert_eq!(kind(&index, "late"), Some(Kind::Closed));
    assert_eq!(kind(&index, "bogus"), Some(Kind::Directory));
    assert_eq!(kind(&index, "gone"), Some(Kind::Directory));
    assert_eq!(kind(&index, "hidden/swapped"), Some(Kind::Directory));
    assert_eq!(kind(&index, "hidden/inner"), Some(Kind::Directory));
    // The bogus one is asked again, the others not.
    fs::write(root.join("bogus/CACHEDIR.TAG"), CACHE_SIGNATURE).expect("signed");
    index.follow(&mut relayed.feed).expect("followed");
    assert_eq!(kind(&index, "bogus"), Some(Kind::Closed));
    relayed.end().expect("ended");
}

#[test]
fn events_lost_are_said_and_the_home_walked_again_is_whole() {
    let home = tempfile::tempdir().expect("a home");
    let root = home.path();
    let group = marking(&[root]);
    let mut index = Index::new(Home::new(opened(root)), Names::new(), 2);
    index.rescan();
    // More than the kernel's queue holds (16384 events), queued before the
    // relay passes any on.
    for number in 0..17_000 {
        fs::write(root.join(number.to_string()), b"").expect("written");
    }
    let mut relayed = Relayed::relaying(group);
    let followed = index.follow(&mut relayed.feed).expect("followed");
    assert!(followed.lost, "{followed:?}");
    index.rescan();
    assert_eq!(index.names().len(), 17_000);
    relayed.end().expect("ended");
}
