// SPDX-License-Identifier: Apache-2.0

//! The names index over a real home: walked, its exclusions held, and
//! followed by a fanotify(7) group relayed as the feed's service relays it
//! -- here one that marks the test's directories one by one, which any
//! user may make, where the service's marks the home's whole file system
//! (tests/namespaced.rs marks a home and a dataset beneath it as the
//! service does, and the VM tier claims the whole file system's mark).

mod common;

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use atomos_search::exclusion::CACHE_SIGNATURE;
use atomos_search::home::Home;
use atomos_search::index::{Changes as _, Error, Index, OwnGroup};
use atomos_search::names::{Identity, Kind, Names, ROOT};
use atomos_search::store;
use atomos_search::walk::{Walked, walk};
use atomos_search_feed::client::Feed;
use atomos_syscall_process::replacement::{self, Existing, Name};

use common::{Relayed, opened};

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

/// A home with each thing the index holds, leaves out or holds closed.
fn sample_home(home: &Path) {
    for directory in [
        "Documents/Projects",
        ".git/objects",
        "Code/app/node_modules/left-pad",
        "Code/app/.jj",
        ".cache/fonts",
        "Documents/.cache",
        ".local/share/Trash/files",
        ".local/share/fonts",
        "build/target",
        "fake-cache",
        "socket-tag",
        "directory-tag/CACHEDIR.TAG",
    ] {
        fs::create_dir_all(home.join(directory)).expect("made");
    }
    for file in [
        "Documents/Report.odt",
        "Documents/Projects/plan.md",
        "Code/app/main.rs",
        ".local/share/Trash/files/old.txt",
        "build/target/out.o",
    ] {
        fs::write(home.join(file), b"").expect("written");
    }
    let mut signature = CACHE_SIGNATURE.to_vec();
    signature.extend_from_slice(b"\n# made by a build\n");
    fs::write(home.join("build/CACHEDIR.TAG"), &signature).expect("tagged");
    fs::write(home.join("fake-cache/CACHEDIR.TAG"), b"Signature: none").expect("written");
    UnixListener::bind(home.join("socket-tag/CACHEDIR.TAG")).expect("a socket");
    symlink("Documents", home.join("link")).expect("a link");
    fs::write(home.join("Stra\u{df}enkarte.pdf"), b"").expect("written");
}

#[test]
fn a_walk_holds_every_name_but_those_left_out_and_closes_a_tagged_cache() {
    let home = tempfile::tempdir().expect("a home");
    sample_home(home.path());
    let mut names = Names::new();
    let walked = walk(&Home::new(opened(home.path())), &mut names, ROOT, None, 4);
    assert_eq!(
        walked,
        Walked {
            listed: 13,
            closed: 1,
            unlisted: 0,
            first_unlisted: None,
            unsigned: vec![names.child(ROOT, b"fake-cache").expect("held")],
        }
    );
    assert_eq!(
        held(&names),
        [
            (".local".to_owned(), Kind::Directory),
            (".local/share".to_owned(), Kind::Directory),
            (".local/share/fonts".to_owned(), Kind::Directory),
            ("Code".to_owned(), Kind::Directory),
            ("Code/app".to_owned(), Kind::Directory),
            ("Code/app/main.rs".to_owned(), Kind::File),
            ("Documents".to_owned(), Kind::Directory),
            ("Documents/.cache".to_owned(), Kind::Directory),
            ("Documents/Projects".to_owned(), Kind::Directory),
            ("Documents/Projects/plan.md".to_owned(), Kind::File),
            ("Documents/Report.odt".to_owned(), Kind::File),
            ("Stra\u{df}enkarte.pdf".to_owned(), Kind::File),
            ("build".to_owned(), Kind::Closed),
            ("directory-tag".to_owned(), Kind::Directory),
            ("directory-tag/CACHEDIR.TAG".to_owned(), Kind::Directory),
            ("fake-cache".to_owned(), Kind::Directory),
            ("fake-cache/CACHEDIR.TAG".to_owned(), Kind::File),
            ("link".to_owned(), Kind::File),
            ("socket-tag".to_owned(), Kind::Directory),
            ("socket-tag/CACHEDIR.TAG".to_owned(), Kind::File),
        ]
    );
}

#[test]
fn a_walk_makes_the_same_index_whatever_number_of_threads_lists_it() {
    let home = tempfile::tempdir().expect("a home");
    sample_home(home.path());
    for number in 0..200 {
        let directory = home.path().join(format!("many/{}", number % 17));
        fs::create_dir_all(&directory).expect("made");
        fs::write(directory.join(format!("note {number}")), b"").expect("written");
    }
    let mut one = Names::new();
    walk(&Home::new(opened(home.path())), &mut one, ROOT, None, 1);
    for threads in [0, 2, 16] {
        let mut many = Names::new();
        walk(
            &Home::new(opened(home.path())),
            &mut many,
            ROOT,
            None,
            threads,
        );
        assert_eq!(
            store::written(&many),
            store::written(&one),
            "{threads} threads"
        );
    }
}

#[test]
fn a_directory_gone_or_no_directory_is_walked_to_nothing() {
    let home = tempfile::tempdir().expect("a home");
    let mut names = Names::new();
    let gone = names.insert(ROOT, b"gone", Kind::Directory).expect("held");
    let file = names.insert(ROOT, b"file", Kind::File).expect("held");
    let home = Home::new(opened(home.path()));
    assert_eq!(walk(&home, &mut names, gone, None, 2).unlisted, 1);
    assert_eq!(walk(&home, &mut names, file, None, 2), Walked::default());
    assert_eq!(walk(&home, &mut names, 99, None, 2), Walked::default());
}

#[test]
fn a_directory_whose_path_leads_to_another_keeps_what_it_held() {
    let home = tempfile::tempdir().expect("a home");
    fs::create_dir(home.path().join("kept")).expect("a directory");
    fs::write(home.path().join("kept/note"), b"").expect("a file");
    let mut names = Names::new();
    let home = Home::new(opened(home.path()));
    walk(&home, &mut names, ROOT, None, 2);
    let kept = names.child(ROOT, b"kept").expect("walked");
    let held = names.children(kept).to_vec();
    assert_eq!(held.len(), 1);
    // The identity the index knows the directory by is not the one its path
    // leads to now: the path names another directory, not listed for it.
    let other = Identity {
        filesystem: [1, 1],
        handle: atomos_syscall::fs::FileHandle::new(1, &[7; 8]).expect("a handle"),
    };
    let walked = walk(&home, &mut names, kept, Some(&other), 2);
    assert_eq!(walked.unlisted, 1);
    assert_eq!(walked.listed, 0);
    assert_eq!(names.children(kept), held);
}

#[test]
fn a_directory_another_file_system_is_mounted_on_is_held_closed() {
    // /dev holds the mounts of /dev/pts, /dev/shm and /dev/mqueue on
    // every Debian system: walked as a home, each is held closed.
    let mounts = atomos_mounts::table().expect("the mount table");
    let beneath: Vec<String> = mounts
        .iter()
        .filter_map(|mount| {
            let name = mount.point.strip_prefix("/dev").ok()?;
            let name = name.to_str()?;
            (!name.is_empty() && !name.contains('/')).then(|| name.to_owned())
        })
        .collect();
    assert!(!beneath.is_empty(), "no mount directly beneath /dev");
    let mut names = Names::new();
    let walked = walk(
        &Home::new(opened(Path::new("/dev"))),
        &mut names,
        ROOT,
        None,
        2,
    );
    assert!(walked.closed >= beneath.len(), "{walked:?}");
    for name in beneath {
        let node = names.child(ROOT, name.as_bytes()).expect(&name);
        assert_eq!(names.kind(node), Some(Kind::Closed), "{name}");
    }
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
    assert_eq!(
        paths(index.names()),
        [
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
    let group = common::group(&[root]);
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

#[test]
fn a_feed_that_cannot_be_read_or_passes_on_no_events_is_said() {
    let home = tempfile::tempdir().expect("a home");
    let mut index = Index::new(Home::new(opened(home.path())), Names::new(), 1);
    // A feed whose service is gone.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    drop(theirs);
    let unread = index.follow(&mut Feed::new(ours)).expect_err("no service");
    assert!(matches!(unread, Error::Feed(_)), "{unread:?}");
    // A service that passes on bytes that are no events.
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    let mut frames = 40_u32.to_le_bytes().to_vec();
    frames.extend([0xFF; 40]);
    frames.extend(0_u32.to_le_bytes());
    theirs.write_all(&frames).expect("written");
    let malformed = index.follow(&mut Feed::new(ours)).expect_err("no events");
    assert!(matches!(malformed, Error::Malformed(_)), "{malformed:?}");
    for error in [unread, malformed] {
        assert_ne!(atomos_error::said(&error), "");
    }
}

/// Requirement: a home that is no home dataset is followed by a group of
/// the person's own, each directory marked as it is opened to be listed,
/// so that nothing made in a directory after its listing goes untold
/// (decision 0205, point 6: "followed by the person's own service";
/// roadmap M22.48). Technique: state transition -- walked, a file made, a
/// directory made with a file in it before it is followed, a file made in
/// that directory after it was walked, a rename out of it and a removal.
/// Oracle: after each following the index holds what the file system
/// holds; no mark was refused; nothing waits once followed.
#[test]
fn a_home_that_is_no_dataset_is_followed_by_the_person_s_own_marks() {
    let home = tempfile::tempdir().expect("a home");
    let root = home.path();
    fs::create_dir(root.join("docs")).expect("made");
    let mut group = OwnGroup::new().expect("a group made without privilege");
    let mut index = Index::new(
        Home::with_own_marks(opened(root), group.group()),
        Names::new(),
        2,
    );
    index.rescan();
    fs::write(root.join("top.txt"), b"").expect("made");
    fs::write(root.join("docs/a.txt"), b"").expect("made");
    fs::create_dir(root.join("new")).expect("made");
    fs::write(root.join("new/early.txt"), b"").expect("made before it was walked");
    let followed = index.follow(&mut group).expect("followed");
    assert!(!followed.lost);
    assert_eq!(
        paths(index.names()),
        ["docs", "docs/a.txt", "new", "new/early.txt", "top.txt"]
    );
    fs::write(root.join("new/late.txt"), b"").expect("made after it was walked");
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&root.join("docs/a.txt")),
        atomos_syscall_process::replacement::Name::path(&root.join("a.txt")),
        atomos_syscall_process::replacement::Existing::Replaced,
    )
    .expect("renamed");
    fs::remove_file(root.join("top.txt")).expect("removed");
    index.follow(&mut group).expect("followed");
    assert_eq!(
        paths(index.names()),
        ["a.txt", "docs", "new", "new/early.txt", "new/late.txt"]
    );
    assert_eq!(index.home().unmarked(), 0);
    assert_eq!(group.waiting().expect("read"), [] as [Vec<u8>; 0]);
}
